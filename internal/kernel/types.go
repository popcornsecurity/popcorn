package kernel

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var (
	reAWSOrgID  = regexp.MustCompile(`^o-[a-z0-9]{4,32}$`)
	reAWSRegion = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d+$`)
)

type Confidence string

const (
	ConfidenceExact   Confidence = "Exact"
	ConfidencePartial Confidence = "Partial"
	ConfidenceStatic  Confidence = "Static"
)

func (c Confidence) Valid() bool {
	return c == ConfidenceExact || c == ConfidencePartial || c == ConfidenceStatic
}

type TargetType string

const (
	TargetSCP TargetType = "scp"
	TargetRCP TargetType = "rcp"
)

func (t TargetType) Valid() bool {
	return t == TargetSCP || t == TargetRCP
}

type TelemetrySpec struct {
	ManagementEvents string   `yaml:"management_events" json:"management_events"` // "write", "read", "all", "none"
	GlobalEvents     bool     `yaml:"global_events" json:"global_events"`
	DataEvents       []string `yaml:"data_events,omitempty" json:"data_events,omitempty"`
}

type EventPrefilter struct {
	Source string   `yaml:"source" json:"source"`
	Names  []string `yaml:"names,omitempty" json:"names,omitempty"`
}

type ParameterSpec struct {
	Type        string `yaml:"type" json:"type"` // "string", "aws_org_id", "string_list", "list[aws_region]", "list[string]"
	Description string `yaml:"description" json:"description"`
	Required    bool   `yaml:"required" json:"required"`
	Default     any    `yaml:"default,omitempty" json:"default,omitempty"`
	Example     any    `yaml:"example,omitempty" json:"example,omitempty"`
}

func (p ParameterSpec) IsList() bool {
	t := strings.ToLower(strings.TrimSpace(p.Type))
	return t == "string_list" || strings.HasPrefix(t, "list[")
}

// Frontmatter represents the YAML header at the top of a Kernel SKILL.md file.
type Frontmatter struct {
	SchemaVersion      int                      `yaml:"schema_version" json:"schema_version"`
	ID                 string                   `yaml:"id" json:"id"`
	Slug               string                   `yaml:"slug,omitempty" json:"slug,omitempty"`
	Title              string                   `yaml:"title" json:"title"`
	Summary            string                   `yaml:"summary,omitempty" json:"summary,omitempty"`
	Provider           string                   `yaml:"provider" json:"provider"`
	Target             TargetType               `yaml:"target" json:"target"`
	Category           string                   `yaml:"category" json:"category"`
	Confidence         Confidence               `yaml:"confidence" json:"confidence"`
	Severity           string                   `yaml:"severity" json:"severity"`
	ByteCost           int                      `yaml:"byte_cost" json:"byte_cost"`
	Telemetry          TelemetrySpec            `yaml:"telemetry,omitempty" json:"telemetry,omitempty"`
	TelemetryAlt       *TelemetrySpec           `yaml:"telemetry_requirements,omitempty" json:"-"`
	Prefilter          []EventPrefilter         `yaml:"prefilter,omitempty" json:"prefilter,omitempty"`
	PrefilterAlt       []EventPrefilter         `yaml:"event_prefilter,omitempty" json:"-"`
	Parameters         map[string]ParameterSpec `yaml:"parameters,omitempty" json:"parameters,omitempty"`
	KnownFootguns      []string                 `yaml:"known_footguns,omitempty" json:"known_footguns,omitempty"`
	ComplianceMappings []string                 `yaml:"compliance_mappings,omitempty" json:"compliance_mappings,omitempty"`
}

// Kernel represents a parsed, deterministically validated Popcorn Kernel.
type Kernel struct {
	Frontmatter
	ShortSlug        string           `json:"short_slug"`
	FullID           string           `json:"full_id"` // e.g. aws-scp-enforce-ec2-imdsv2
	RawMarkdown      string           `json:"-"`
	RawPolicyJSON    string           `json:"policy_json"`
	MinifiedPolicy   string           `json:"minified_policy"`
	RawMatcherSQL    string           `json:"matcher_sql,omitempty"`
	RolloutPlaybook  string           `json:"rollout_playbook"`
	SourcePath       string           `json:"source_path,omitempty"`
	ParsedStatements []map[string]any `json:"-"`
}

// Pack represents a goal-based starter pack or flagship baseline manifest.
type Pack struct {
	SchemaVersion    int      `yaml:"schema_version" json:"schema_version"`
	ID               string   `yaml:"id" json:"id"`
	Title            string   `yaml:"title" json:"title"`
	Description      string   `yaml:"description" json:"description"`
	Order            int      `yaml:"order,omitempty" json:"order,omitempty"`
	RecommendedStage string   `yaml:"recommended_stage,omitempty" json:"recommended_stage,omitempty"`
	Kernels          []string `yaml:"kernels" json:"kernels"`
}

// FixtureSuite represents a Kernel's tests.yaml file.
type FixtureSuite struct {
	Parameters map[string]any `yaml:"parameters,omitempty"`
	Cases      []FixtureCase  `yaml:"cases"`
}

type FixtureCase struct {
	Name        string         `yaml:"name"`
	Description string         `yaml:"description,omitempty"`
	ExpectMatch bool           `yaml:"expect_match"`
	Parameters  map[string]any `yaml:"parameters,omitempty"`
	Event       map[string]any `yaml:"event"`
}

// RenderStatements substitutes configured parameters into the Kernel's IAM statement(s) JSON (object or array of objects).
func (k *Kernel) RenderStatements(params map[string]any) ([]map[string]any, string, error) {
	resolved, err := k.resolveParameters(params)
	if err != nil {
		return nil, "", err
	}

	var rawNode any
	if err := json.Unmarshal([]byte(k.MinifiedPolicy), &rawNode); err != nil {
		return nil, "", fmt.Errorf("kernel %s invalid policy JSON: %w", k.ID, err)
	}

	substituted, err := substituteJSONValue(rawNode, resolved)
	if err != nil {
		return nil, "", fmt.Errorf("kernel %s policy parameter substitution: %w", k.ID, err)
	}

	var stmts []map[string]any
	switch node := substituted.(type) {
	case map[string]any:
		stmts = []map[string]any{node}
	case []any:
		if len(node) == 0 {
			return nil, "", fmt.Errorf("kernel %s policy statement array cannot be empty", k.ID)
		}
		for _, item := range node {
			obj, ok := item.(map[string]any)
			if !ok {
				return nil, "", fmt.Errorf("kernel %s policy array item must be object", k.ID)
			}
			stmts = append(stmts, obj)
		}
	default:
		return nil, "", fmt.Errorf("kernel %s policy root must be object or array of objects", k.ID)
	}

	baseSid := SidForSlug(k.ShortSlug)
	for i, obj := range stmts {
		if _, hasSid := obj["Sid"]; !hasSid {
			if len(stmts) == 1 {
				obj["Sid"] = baseSid
			} else {
				obj["Sid"] = fmt.Sprintf("%s%d", baseSid, i+1)
			}
		}
	}

	var raw []byte
	if len(stmts) == 1 {
		raw, err = json.Marshal(stmts[0])
	} else {
		raw, err = json.Marshal(stmts)
	}
	if err != nil {
		return nil, "", err
	}
	return stmts, string(raw), nil
}

// RenderPolicy renders a single-statement policy (or the first statement of a multi-statement Kernel).
func (k *Kernel) RenderPolicy(params map[string]any) (map[string]any, string, error) {
	stmts, raw, err := k.RenderStatements(params)
	if err != nil {
		return nil, "", err
	}
	return stmts[0], raw, nil
}

// RenderMatcherSQL substitutes configured parameters into the Kernel's SQL predicate safely.
func (k *Kernel) RenderMatcherSQL(params map[string]any) (string, error) {
	if k.Confidence == ConfidenceStatic {
		return "", nil
	}
	resolved, err := k.resolveParameters(params)
	if err != nil {
		return "", err
	}
	sqlText := strings.TrimSpace(k.RawMatcherSQL)
	for name, spec := range k.Parameters {
		val, exists := resolved[name]
		if !exists {
			continue
		}
		lit, err := toSQLLiteral(val, spec.Type)
		if err != nil {
			return "", fmt.Errorf("kernel %s SQL parameter %q: %w", k.ID, name, err)
		}
		patterns := []string{
			"${" + name + "}",
			"{{ sql_list(params." + name + ") }}",
			"{{sql_list(params." + name + ")}}",
			"{{ sql_string(params." + name + ") }}",
			"{{sql_string(params." + name + ")}}",
			"{{ params." + name + " }}",
			"{{params." + name + "}}",
		}
		for _, pat := range patterns {
			sqlText = strings.ReplaceAll(sqlText, pat, lit)
		}
	}
	if strings.Contains(sqlText, "{{") || strings.Contains(sqlText, "${") {
		return "", fmt.Errorf("kernel %s has unresolved SQL parameter placeholder in: %s", k.ID, sqlText)
	}
	return sqlText, nil
}

// RenderPrefilterSQL builds an optional fast SQL prefilter predicate for the Kernel's declared event_prefilter.
func (k *Kernel) RenderPrefilterSQL() string {
	if len(k.Prefilter) == 0 {
		return "TRUE"
	}
	var clauses []string
	for _, pf := range k.Prefilter {
		src := strings.TrimSpace(pf.Source)
		if src == "" || src == "*" {
			return "TRUE"
		}
		srcLit := "'" + strings.ReplaceAll(src, "'", "''") + "'"
		var names []string
		wildcard := len(pf.Names) == 0
		for _, n := range pf.Names {
			n = strings.TrimSpace(n)
			if n == "*" || n == "" {
				wildcard = true
				break
			}
			names = append(names, "'"+strings.ReplaceAll(n, "'", "''")+"'")
		}
		if wildcard {
			clauses = append(clauses, fmt.Sprintf("(eventSource = %s)", srcLit))
		} else {
			clauses = append(clauses, fmt.Sprintf("(eventSource = %s AND eventName IN (%s))", srcLit, strings.Join(names, ", ")))
		}
	}
	if len(clauses) == 0 {
		return "TRUE"
	}
	return "(" + strings.Join(clauses, " OR ") + ")"
}

func (k *Kernel) resolveParameters(provided map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(k.Parameters))
	for name, spec := range k.Parameters {
		var val any
		var ok bool
		if provided != nil {
			val, ok = provided[name]
		}
		if !ok || val == nil {
			if spec.Default != nil {
				val = spec.Default
				ok = true
			}
		}
		if !ok || val == nil {
			if spec.Required {
				return nil, fmt.Errorf("missing required parameter %q for kernel %s", name, k.ID)
			}
			continue
		}
		norm, err := normalizeParamValue(val, spec.Type)
		if err != nil {
			return nil, fmt.Errorf("parameter %q for kernel %s: %w", name, k.ID, err)
		}
		out[name] = norm
	}
	return out, nil
}

func normalizeParamValue(val any, typ string) (any, error) {
	t := strings.ToLower(strings.TrimSpace(typ))
	switch t {
	case "string", "", "aws_org_id":
		s, ok := val.(string)
		if !ok {
			return nil, fmt.Errorf("expected string, got %T", val)
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, fmt.Errorf("string parameter cannot be empty")
		}
		if t == "aws_org_id" && !reAWSOrgID.MatchString(s) {
			return nil, fmt.Errorf("invalid AWS Organization ID %q (expected o-...)", s)
		}
		return s, nil
	case "string_list", "list[string]", "list[aws_region]":
		var res []string
		switch v := val.(type) {
		case []string:
			for _, item := range v {
				trimmed := strings.TrimSpace(item)
				if trimmed == "" {
					return nil, fmt.Errorf("list item cannot be empty")
				}
				res = append(res, trimmed)
			}
		case []any:
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return nil, fmt.Errorf("expected string element, got %T", item)
				}
				trimmed := strings.TrimSpace(s)
				if trimmed == "" {
					return nil, fmt.Errorf("list item cannot be empty")
				}
				res = append(res, trimmed)
			}
		case string:
			for _, p := range strings.Split(v, ",") {
				trimmed := strings.TrimSpace(p)
				if trimmed != "" {
					res = append(res, trimmed)
				}
			}
		default:
			return nil, fmt.Errorf("expected list of strings, got %T", val)
		}
		if len(res) == 0 {
			return nil, fmt.Errorf("list parameter cannot be empty")
		}
		if t == "list[aws_region]" {
			for _, reg := range res {
				if !reAWSRegion.MatchString(reg) {
					return nil, fmt.Errorf("invalid AWS region %q", reg)
				}
			}
		}
		return res, nil
	default:
		return nil, fmt.Errorf("unsupported parameter type %q", typ)
	}
}

func extractPlaceholderName(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "${") && strings.HasSuffix(trimmed, "}") && !strings.HasPrefix(trimmed, "${aws:") {
		return strings.TrimSpace(trimmed[2 : len(trimmed)-1]), true
	}
	if strings.HasPrefix(trimmed, "{{") && strings.HasSuffix(trimmed, "}}") {
		inner := strings.TrimSpace(trimmed[2 : len(trimmed)-2])
		inner = strings.TrimPrefix(inner, "params.")
		return strings.TrimSpace(inner), true
	}
	return "", false
}

func substituteJSONValue(v any, params map[string]any) (any, error) {
	switch node := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(node))
		for k, child := range node {
			sub, err := substituteJSONValue(child, params)
			if err != nil {
				return nil, err
			}
			out[k] = sub
		}
		return out, nil
	case []any:
		out := make([]any, 0, len(node))
		for _, elem := range node {
			if str, ok := elem.(string); ok {
				if paramName, isFull := extractPlaceholderName(str); isFull {
					val, exists := params[paramName]
					if !exists {
						return nil, fmt.Errorf("unresolved parameter %q", paramName)
					}
					if list, isList := val.([]string); isList {
						for _, item := range list {
							out = append(out, item)
						}
						continue
					}
				}
			}
			sub, err := substituteJSONValue(elem, params)
			if err != nil {
				return nil, err
			}
			out = append(out, sub)
		}
		return out, nil
	case string:
		if paramName, isFull := extractPlaceholderName(node); isFull {
			val, exists := params[paramName]
			if !exists {
				return nil, fmt.Errorf("unresolved parameter %q", paramName)
			}
			switch tv := val.(type) {
			case string:
				return tv, nil
			case []string:
				if len(tv) == 1 {
					return tv[0], nil
				}
				anySlice := make([]any, len(tv))
				for i, item := range tv {
					anySlice[i] = item
				}
				return anySlice, nil
			}
		}
		res := node
		for name, val := range params {
			strVal, ok := val.(string)
			if !ok {
				continue
			}
			for _, pat := range []string{"${" + name + "}", "{{ params." + name + " }}", "{{params." + name + "}}"} {
				res = strings.ReplaceAll(res, pat, strVal)
			}
		}
		if strings.Contains(res, "{{") {
			return nil, fmt.Errorf("unresolved placeholder in %q", res)
		}
		if idx := strings.Index(res, "${"); idx >= 0 && !strings.HasPrefix(res[idx:], "${aws:") {
			return nil, fmt.Errorf("unresolved placeholder in %q", res)
		}
		return res, nil
	default:
		return v, nil
	}
}

func toSQLLiteral(val any, typ string) (string, error) {
	escape := func(s string) (string, error) {
		for _, r := range s {
			if r == 0 || r == '\n' || r == '\r' {
				return "", fmt.Errorf("invalid control character in SQL parameter")
			}
		}
		return "'" + strings.ReplaceAll(s, "'", "''") + "'", nil
	}
	switch v := val.(type) {
	case string:
		return escape(v)
	case []string:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			lit, err := escape(item)
			if err != nil {
				return "", err
			}
			parts = append(parts, lit)
		}
		return strings.Join(parts, ", "), nil
	default:
		return "", fmt.Errorf("unsupported value %T for SQL parameter (%s)", val, typ)
	}
}

// SidForSlug converts a kebab-case slug like "enforce-ec2-imdsv2" into PascalCase alphanumeric IAM Sid "PopcornEnforceEc2Imdsv2".
func SidForSlug(slug string) string {
	var b strings.Builder
	b.WriteString("Popcorn")
	capNext := true
	for _, r := range slug {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			if capNext && r >= 'a' && r <= 'z' {
				b.WriteRune(r - ('a' - 'A'))
			} else {
				b.WriteRune(r)
			}
			capNext = false
		} else {
			capNext = true
		}
	}
	return b.String()
}
