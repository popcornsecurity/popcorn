package compiler

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/popcornsecurity/popcorn/internal/config"
	"github.com/popcornsecurity/popcorn/internal/kernel"
	"github.com/popcornsecurity/popcorn/internal/waiver"
)

var reAlnumSid = regexp.MustCompile(`^[A-Za-z0-9]+$`)

// RecoveryCriticalActions are IAM/STS/SSO/Organizations actions whose denial without break-glass exemption risks permanent account lockout.
var RecoveryCriticalActions = []string{
	"sts:assumerole",
	"sts:assumerolewithsaml",
	"sts:assumerolewithwebidentity",
	"sso:federate",
	"iam:attachrolepolicy",
	"iam:putrolepolicy",
	"iam:updateassumerolepolicy",
	"organizations:detachpolicy",
	"organizations:updatepolicy",
}

type CompileInput struct {
	Target               config.TargetConfig
	Kernels              []*kernel.Kernel
	Parameters           map[string]any
	ActiveWaivers        *waiver.WaiverSet
	BreakGlassPrincipals []string
	AutoExemptBreakGlass bool // Injects break-glass ArnNotLike automatically if a statement would otherwise risk recovery lockout
	Budget               config.BudgetConfig
}

type PackedPolicy struct {
	Name            string            `json:"name"`
	ResourceSlug    string            `json:"resource_slug"`
	FileName        string            `json:"file_name"`
	PolicyType      string            `json:"policy_type"` // SERVICE_CONTROL_POLICY or RESOURCE_CONTROL_POLICY
	TargetKind      kernel.TargetType `json:"target_kind"` // scp or rcp
	KernelIDs       []string          `json:"kernel_ids"`
	MinifiedJSON    string            `json:"minified_json"`
	PrettyJSON      string            `json:"pretty_json"`
	ByteLength      int               `json:"byte_length"`
	MaxPayloadBytes int               `json:"max_payload_bytes"`
	MaxAWSBytes     int               `json:"max_aws_bytes"`
	HeadroomLeft    int               `json:"headroom_left"`
	SHA256          string            `json:"sha256"`
}

type AppliedWaiverSummary struct {
	ID         string   `json:"id"`
	KernelID   string   `json:"kernel_id"`
	Principals []string `json:"principals"`
	Owner      string   `json:"owner"`
	Ticket     string   `json:"ticket"`
	ExpiresAt  string   `json:"expires_at"`
}

type CompileOutput struct {
	TargetID             string                 `json:"target_id"`
	TargetName           string                 `json:"target_name"`
	AWSTargetID          string                 `json:"aws_target_id"`
	BreakGlassPrincipals []string               `json:"break_glass_principals"`
	BreakGlassVerified   bool                   `json:"break_glass_verified"`
	Policies             []PackedPolicy         `json:"policies"`
	SCPSlotsUsed         int                    `json:"scp_slots_used"`
	SCPSlotsAvailable    int                    `json:"scp_slots_available"`
	RCPSlotsUsed         int                    `json:"rcp_slots_used"`
	RCPSlotsAvailable    int                    `json:"rcp_slots_available"`
	TotalBytesUsed       int                    `json:"total_bytes_used"`
	AppliedWaivers       []AppliedWaiverSummary `json:"applied_waivers,omitempty"`
	PrunedExpiredWaivers []string               `json:"pruned_expired_waivers,omitempty"`
}

type preparedStatement struct {
	KernelID string
	Target   kernel.TargetType
	Sid      string
	Obj      map[string]any
	Minified string
	Bytes    int
}

// Compile validates IAM syntax, injects active waivers, verifies break-glass lockout safety, and bin-packs policies within v1 budgets.
func Compile(in CompileInput) (*CompileOutput, error) {
	if len(in.Kernels) == 0 {
		return nil, errors.New("no kernels selected for compilation")
	}
	if len(in.BreakGlassPrincipals) == 0 {
		return nil, errors.New("lockout safety check failed: at least one break_glass_principal must be configured before compiling policies")
	}
	for _, bg := range in.BreakGlassPrincipals {
		bg = strings.TrimSpace(bg)
		if bg == "" || bg == "*" {
			return nil, fmt.Errorf("invalid break_glass_principal %q: cannot be empty or '*'", bg)
		}
		if !strings.HasPrefix(bg, "arn:aws") {
			return nil, fmt.Errorf("invalid break_glass_principal %q: must be an IAM ARN pattern", bg)
		}
	}

	budget := in.Budget
	if budget.MaxPolicyBytes <= 0 {
		budget.MaxPolicyBytes = config.DefaultMaxPolicyBytes
	}
	if budget.HeadroomBytes == 0 && budget.MaxPolicyBytes == config.DefaultMaxPolicyBytes {
		budget.HeadroomBytes = config.DefaultHeadroomBytes
	}
	if budget.MaxAttachments <= 0 {
		budget.MaxAttachments = config.DefaultMaxAttachments
	}
	maxPayload := budget.EffectivePayloadBytes()

	out := &CompileOutput{
		TargetID:             in.Target.ID,
		TargetName:           in.Target.Name,
		AWSTargetID:          in.Target.AWSTargetID,
		BreakGlassPrincipals: append([]string(nil), in.BreakGlassPrincipals...),
		SCPSlotsAvailable:    in.Target.AvailableSlots("scp", budget.MaxAttachments),
		RCPSlotsAvailable:    in.Target.AvailableSlots("rcp", budget.MaxAttachments),
	}

	if in.ActiveWaivers != nil {
		for _, exp := range in.ActiveWaivers.Expired {
			if exp.AppliesToTarget(in.Target.ID, in.Target.AWSTargetID, in.Target.Accounts) {
				out.PrunedExpiredWaivers = append(out.PrunedExpiredWaivers, exp.ID)
			}
		}
	}

	var scpStmts []preparedStatement
	var rcpStmts []preparedStatement
	seenWaivers := map[string]bool{}

	for _, k := range in.Kernels {
		stmtObjs, _, err := k.RenderStatements(in.Parameters)
		if err != nil {
			return nil, err
		}

		// Collect active waivers scoped to this Kernel and Target
		var waiverPrincipals []string
		if in.ActiveWaivers != nil {
			matching := in.ActiveWaivers.ActiveForKernelAndTarget(k.ID, in.Target.ID, in.Target.AWSTargetID, in.Target.Accounts, nil)
			for _, w := range matching {
				waiverPrincipals = append(waiverPrincipals, w.Principals...)
				if !seenWaivers[w.ID] {
					seenWaivers[w.ID] = true
					out.AppliedWaivers = append(out.AppliedWaivers, AppliedWaiverSummary{
						ID:         w.ID,
						KernelID:   k.ID,
						Principals: append([]string(nil), w.Principals...),
						Owner:      w.Owner,
						Ticket:     w.Ticket,
						ExpiresAt:  w.ExpiresAt,
					})
				}
			}
		}

		for _, stmtObj := range stmtObjs {
			if len(waiverPrincipals) > 0 {
				injectArnNotLike(stmtObj, waiverPrincipals)
			}

			// Validate IAM statement grammar
			if err := ValidateIAMStatement(stmtObj, k.Target); err != nil {
				return nil, fmt.Errorf("kernel %s IAM grammar error: %w", k.ID, err)
			}

			// Check break-glass admin lockout risk
			if err := CheckStatementLockout(stmtObj, in.BreakGlassPrincipals); err != nil {
				if in.AutoExemptBreakGlass {
					injectArnNotLike(stmtObj, in.BreakGlassPrincipals)
					if err2 := CheckStatementLockout(stmtObj, in.BreakGlassPrincipals); err2 != nil {
						return nil, fmt.Errorf("kernel %s admin lockout check failed even after break-glass exemption: %w", k.ID, err2)
					}
				} else {
					return nil, fmt.Errorf("kernel %s admin lockout check failed: %w", k.ID, err)
				}
			}

			rawBytes, err := marshalCanonicalMinified(stmtObj)
			if err != nil {
				return nil, err
			}
			sid, _ := stmtObj["Sid"].(string)
			ps := preparedStatement{
				KernelID: k.ID,
				Target:   k.Target,
				Sid:      sid,
				Obj:      stmtObj,
				Minified: string(rawBytes),
				Bytes:    len(rawBytes),
			}
			if k.Target == kernel.TargetRCP {
				rcpStmts = append(rcpStmts, ps)
			} else {
				scpStmts = append(scpStmts, ps)
			}
		}
	}

	out.BreakGlassVerified = true

	if len(scpStmts) > 0 {
		packedSCPs, err := binPackStatements(in.Target.ID, kernel.TargetSCP, scpStmts, maxPayload, budget.MaxPolicyBytes, out.SCPSlotsAvailable)
		if err != nil {
			return nil, err
		}
		out.SCPSlotsUsed = len(packedSCPs)
		out.Policies = append(out.Policies, packedSCPs...)
	}

	if len(rcpStmts) > 0 {
		packedRCPs, err := binPackStatements(in.Target.ID, kernel.TargetRCP, rcpStmts, maxPayload, budget.MaxPolicyBytes, out.RCPSlotsAvailable)
		if err != nil {
			return nil, err
		}
		out.RCPSlotsUsed = len(packedRCPs)
		out.Policies = append(out.Policies, packedRCPs...)
	}

	for _, p := range out.Policies {
		out.TotalBytesUsed += p.ByteLength
	}
	return out, nil
}

// ValidateIAMStatement enforces AWS Organizations SCP & RCP JSON statement grammar.
func ValidateIAMStatement(stmt map[string]any, target kernel.TargetType) error {
	sid, ok := stmt["Sid"].(string)
	if !ok || !reAlnumSid.MatchString(sid) {
		return fmt.Errorf("Sid %q must be non-empty alphanumeric ASCII", sid)
	}
	effect, _ := stmt["Effect"].(string)
	if effect != "Deny" {
		return fmt.Errorf("Effect must be \"Deny\", got %q", effect)
	}
	_, hasAction := stmt["Action"]
	_, hasNotAction := stmt["NotAction"]
	if hasAction == hasNotAction {
		return errors.New("statement must contain exactly one of Action or NotAction")
	}
	if hasAction {
		if err := validateStringOrList(stmt["Action"], "Action"); err != nil {
			return err
		}
	} else {
		if err := validateStringOrList(stmt["NotAction"], "NotAction"); err != nil {
			return err
		}
	}
	if err := validateStringOrList(stmt["Resource"], "Resource"); err != nil {
		return err
	}

	if target == kernel.TargetSCP {
		if _, hasPrincipal := stmt["Principal"]; hasPrincipal {
			return errors.New("AWS SERVICE_CONTROL_POLICY statements must not include a Principal element")
		}
	} else if target == kernel.TargetRCP {
		p, hasPrincipal := stmt["Principal"]
		if !hasPrincipal || p != "*" {
			return errors.New("AWS RESOURCE_CONTROL_POLICY statements must specify Principal: \"*\"")
		}
	}

	if condRaw, hasCond := stmt["Condition"]; hasCond && condRaw != nil {
		condMap, ok := condRaw.(map[string]any)
		if !ok {
			return errors.New("Condition must be a JSON object")
		}
		for op, kvRaw := range condMap {
			if strings.TrimSpace(op) == "" {
				return errors.New("Condition operator cannot be empty")
			}
			kvMap, ok := kvRaw.(map[string]any)
			if !ok || len(kvMap) == 0 {
				return fmt.Errorf("Condition operator %q must map to a non-empty key-value object", op)
			}
			for condKey, condVal := range kvMap {
				if strings.TrimSpace(condKey) == "" {
					return fmt.Errorf("Condition operator %q has empty condition key", op)
				}
				if err := validateConditionValue(condVal, condKey); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateStringOrList(v any, field string) error {
	switch tv := v.(type) {
	case string:
		if strings.TrimSpace(tv) == "" {
			return fmt.Errorf("%s string cannot be empty", field)
		}
		return nil
	case []string:
		if len(tv) == 0 {
			return fmt.Errorf("%s list cannot be empty", field)
		}
		for _, item := range tv {
			if strings.TrimSpace(item) == "" {
				return fmt.Errorf("%s list item cannot be empty", field)
			}
		}
		return nil
	case []any:
		if len(tv) == 0 {
			return fmt.Errorf("%s list cannot be empty", field)
		}
		for _, item := range tv {
			s, ok := item.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return fmt.Errorf("%s list must contain non-empty strings", field)
			}
		}
		return nil
	default:
		return fmt.Errorf("%s must be string or list of strings, got %T", field, v)
	}
}

func validateConditionValue(v any, key string) error {
	switch tv := v.(type) {
	case string:
		if tv == "" {
			return fmt.Errorf("condition key %q has empty string value", key)
		}
		return nil
	case bool:
		return nil
	case []string:
		if len(tv) == 0 {
			return fmt.Errorf("condition key %q has empty array", key)
		}
		return nil
	case []any:
		if len(tv) == 0 {
			return fmt.Errorf("condition key %q has empty array", key)
		}
		return nil
	default:
		return fmt.Errorf("condition key %q has unsupported value type %T", key, v)
	}
}

// CheckStatementLockout verifies that an IAM Deny statement cannot lock out configured break-glass admin principals
// from assuming recovery roles, managing IAM/Organizations policies, or federating via SSO.
func CheckStatementLockout(stmt map[string]any, breakGlass []string) error {
	// 1. Verify the statement does not explicitly target any break-glass principal via ArnLike/ArnEquals.
	if condMap, ok := stmt["Condition"].(map[string]any); ok {
		for _, op := range []string{"ArnLike", "ArnEquals", "StringLike", "StringEquals"} {
			if kv, has := condMap[op].(map[string]any); has {
				if pVal, hasP := kv["aws:PrincipalArn"]; hasP {
					targets := toStringSlice(pVal)
					// If scoped purely to member root (arn:aws:iam::*:root), break-glass IAM roles cannot be locked out.
					allRoot := len(targets) > 0
					for _, t := range targets {
						if !strings.HasSuffix(t, ":root") {
							allRoot = false
						}
						for _, bg := range breakGlass {
							if arnPatternsOverlap(t, bg) {
								return fmt.Errorf("statement explicitly targets break-glass principal %q via %s=%q", bg, op, t)
							}
						}
					}
					if allRoot {
						return nil
					}
				}
			}
		}
	}

	// 2. Check whether the statement denies any recovery-critical action (STS AssumeRole, SSO, IAM role recovery, Orgs policy detach).
	var blockedCritical []string
	for _, crit := range RecoveryCriticalActions {
		if statementMatchesAction(stmt, crit) {
			blockedCritical = append(blockedCritical, crit)
		}
	}
	if len(blockedCritical) == 0 {
		return nil
	}

	// 3. Statement covers recovery-critical actions: every configured break-glass principal MUST be exempted via ArnNotLike/ArnNotEquals on aws:PrincipalArn.
	exempted := extractExemptedPrincipals(stmt)
	for _, bg := range breakGlass {
		covered := false
		for _, ex := range exempted {
			if ex == bg || wildcardCovers(ex, bg) {
				covered = true
				break
			}
		}
		if !covered {
			return fmt.Errorf("statement denies recovery-critical action(s) [%s] without exempting break-glass principal %q in Condition.ArnNotLike[\"aws:PrincipalArn\"]",
				strings.Join(blockedCritical, ", "), bg)
		}
	}
	return nil
}

func statementMatchesAction(stmt map[string]any, actionLower string) bool {
	if actRaw, hasAct := stmt["Action"]; hasAct {
		for _, pat := range toStringSlice(actRaw) {
			if wildcardCovers(strings.ToLower(pat), actionLower) {
				return true
			}
		}
		return false
	}
	if notActRaw, hasNot := stmt["NotAction"]; hasNot {
		for _, pat := range toStringSlice(notActRaw) {
			if wildcardCovers(strings.ToLower(pat), actionLower) {
				return false
			}
		}
		return true
	}
	return false
}

func extractExemptedPrincipals(stmt map[string]any) []string {
	condMap, ok := stmt["Condition"].(map[string]any)
	if !ok {
		return nil
	}
	var out []string
	for _, op := range []string{"ArnNotLike", "ArnNotEquals", "ArnNotLikeIfExists"} {
		if kv, ok := condMap[op].(map[string]any); ok {
			if pVal, has := kv["aws:PrincipalArn"]; has {
				out = append(out, toStringSlice(pVal)...)
			}
		}
	}
	return out
}

func injectArnNotLike(stmt map[string]any, principals []string) {
	condMap, ok := stmt["Condition"].(map[string]any)
	if !ok || condMap == nil {
		condMap = map[string]any{}
		stmt["Condition"] = condMap
	}
	arnNotLike, ok := condMap["ArnNotLike"].(map[string]any)
	if !ok || arnNotLike == nil {
		arnNotLike = map[string]any{}
		condMap["ArnNotLike"] = arnNotLike
	}
	existing := toStringSlice(arnNotLike["aws:PrincipalArn"])
	seen := map[string]bool{}
	var merged []string
	for _, p := range append(existing, principals...) {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			merged = append(merged, p)
		}
	}
	sort.Strings(merged)
	if len(merged) == 1 {
		arnNotLike["aws:PrincipalArn"] = merged[0]
	} else if len(merged) > 1 {
		anyList := make([]any, len(merged))
		for i, s := range merged {
			anyList[i] = s
		}
		arnNotLike["aws:PrincipalArn"] = anyList
	}
}

func binPackStatements(targetID string, kind kernel.TargetType, stmts []preparedStatement, maxPayloadBytes, maxAWSBytes, availableSlots int) ([]PackedPolicy, error) {
	if availableSlots <= 0 {
		return nil, fmt.Errorf("budget exceeded for target %q (%s): 0 attachment slots available", targetID, strings.ToUpper(string(kind)))
	}

	// Deterministic First-Fit Decreasing sort: largest statement first, tie-break by Sid ascending.
	sorted := make([]preparedStatement, len(stmts))
	copy(sorted, stmts)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Bytes != sorted[j].Bytes {
			return sorted[i].Bytes > sorted[j].Bytes
		}
		return sorted[i].Sid < sorted[j].Sid
	})

	type bin struct {
		stmts []preparedStatement
	}
	var bins []bin

	for _, st := range sorted {
		// Verify single statement alone fits inside maxPayloadBytes
		singleMin, _, err := renderPolicyDocument([]preparedStatement{st})
		if err != nil {
			return nil, err
		}
		if len(singleMin) > maxPayloadBytes {
			return nil, fmt.Errorf("kernel %s compiled statement (%d bytes) exceeds effective single-policy payload budget (%d bytes = %d max - %d headroom)",
				st.KernelID, len(singleMin), maxPayloadBytes, maxAWSBytes, maxAWSBytes-maxPayloadBytes)
		}

		placed := false
		for bIdx := range bins {
			candidate := append(append([]preparedStatement(nil), bins[bIdx].stmts...), st)
			minBytes, _, err := renderPolicyDocument(candidate)
			if err != nil {
				return nil, err
			}
			if len(minBytes) <= maxPayloadBytes {
				bins[bIdx].stmts = candidate
				placed = true
				break
			}
		}
		if !placed {
			bins = append(bins, bin{stmts: []preparedStatement{st}})
		}
	}

	if len(bins) > availableSlots {
		return nil, fmt.Errorf("attachment slot budget exceeded for target %q (%s): packed statements require %d policies, but only %d attachment slot(s) are available",
			targetID, strings.ToUpper(string(kind)), len(bins), availableSlots)
	}

	awsPolicyType := "SERVICE_CONTROL_POLICY"
	if kind == kernel.TargetRCP {
		awsPolicyType = "RESOURCE_CONTROL_POLICY"
	}

	out := make([]PackedPolicy, 0, len(bins))
	for idx, b := range bins {
		// Sort statements within each policy alphabetically by Sid for clean, reviewable diffs
		sort.Slice(b.stmts, func(i, j int) bool {
			return b.stmts[i].Sid < b.stmts[j].Sid
		})
		minBytes, prettyBytes, err := renderPolicyDocument(b.stmts)
		if err != nil {
			return nil, err
		}
		var kernelIDs []string
		for _, s := range b.stmts {
			kernelIDs = append(kernelIDs, s.KernelID)
		}
		sort.Strings(kernelIDs)

		slug := fmt.Sprintf("popcorn_%s_%s_%d", sanitizeIdent(targetID), string(kind), idx+1)
		name := fmt.Sprintf("popcorn-%s-%s-%d", sanitizeKebab(targetID), string(kind), idx+1)
		fileName := fmt.Sprintf("policies/%s.json", name)
		sum := sha256.Sum256(minBytes)

		out = append(out, PackedPolicy{
			Name:            name,
			ResourceSlug:    slug,
			FileName:        fileName,
			PolicyType:      awsPolicyType,
			TargetKind:      kind,
			KernelIDs:       kernelIDs,
			MinifiedJSON:    string(minBytes),
			PrettyJSON:      string(prettyBytes),
			ByteLength:      len(minBytes),
			MaxPayloadBytes: maxPayloadBytes,
			MaxAWSBytes:     maxAWSBytes,
			HeadroomLeft:    maxAWSBytes - len(minBytes),
			SHA256:          hex.EncodeToString(sum[:]),
		})
	}
	return out, nil
}

type orderedPolicyDoc struct {
	Version   string           `json:"Version"`
	Statement []map[string]any `json:"Statement"`
}

func renderPolicyDocument(stmts []preparedStatement) ([]byte, []byte, error) {
	doc := orderedPolicyDoc{
		Version:   "2012-10-17",
		Statement: make([]map[string]any, len(stmts)),
	}
	for i, s := range stmts {
		doc.Statement[i] = s.Obj
	}
	minBytes, err := marshalCanonicalMinified(doc)
	if err != nil {
		return nil, nil, err
	}
	var prettyBuf bytes.Buffer
	if err := json.Indent(&prettyBuf, minBytes, "", "  "); err != nil {
		return nil, nil, err
	}
	return minBytes, prettyBuf.Bytes(), nil
}

func marshalCanonicalMinified(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return nil, err
	}
	return compact.Bytes(), nil
}

func toStringSlice(v any) []string {
	switch tv := v.(type) {
	case string:
		return []string{tv}
	case []string:
		return append([]string(nil), tv...)
	case []any:
		var out []string
		for _, item := range tv {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// wildcardCovers reports whether IAM wildcard pattern pat ('*' and '?') matches target.
func wildcardCovers(pat, target string) bool {
	if pat == "*" || pat == target {
		return true
	}
	// Convert wildcard pattern to anchored regex
	var b strings.Builder
	b.WriteString("^")
	for _, r := range pat {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return false
	}
	return re.MatchString(target)
}

func arnPatternsOverlap(a, b string) bool {
	return wildcardCovers(a, b) || wildcardCovers(b, a)
}

func sanitizeIdent(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "target"
	}
	return res
}

func sanitizeKebab(s string) string {
	return strings.ReplaceAll(sanitizeIdent(s), "_", "-")
}
