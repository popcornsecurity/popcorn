package simulator

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/popcornsecurity/popcorn/internal/kernel"
)

type compiledKernelPredicate struct {
	Kernel      *kernel.Kernel
	RawSQL      string
	ExemptSQL   string
	UnwaivedSQL string
}

// BuildSinglePassSQL compiles all non-Static Kernels into ONE SQL aggregation scan over tableExpr.
func BuildSinglePassSQL(tableExpr string, req SimulateRequest) (string, []compiledKernelPredicate, error) {
	var compiled []compiledKernelPredicate
	for _, k := range req.Kernels {
		if k.Confidence == kernel.ConfidenceStatic {
			continue
		}
		rawPred, err := k.RenderMatcherSQL(req.Parameters)
		if err != nil {
			return "", nil, err
		}
		exempt := scpExemption(k, req.ManagementAccount)
		exemptHits := "(" + rawPred + ") AND (" + exempt + ")"
		rawPred = "(" + rawPred + ") AND NOT (" + exempt + ")"
		waiverNotExpr := buildWaiverExclusionSQL(k.ID, req.ActiveWaivers)
		unwaivedPred := "(" + rawPred + ")"
		if waiverNotExpr != "" {
			unwaivedPred = fmt.Sprintf("((%s) AND NOT (%s))", rawPred, waiverNotExpr)
		}
		compiled = append(compiled, compiledKernelPredicate{
			Kernel: k,
			RawSQL: rawPred, ExemptSQL: exemptHits,
			UnwaivedSQL: unwaivedPred,
		})
	}

	selectCols := []string{
		"COALESCE(recipientAccountId, '') AS account_id", "COALESCE(awsRegion, '') AS observed_region",
		"COUNT(*) AS total_events",
		"COALESCE(MIN(eventTime), '') AS min_event_time",
		"COALESCE(MAX(eventTime), '') AS max_event_time",
	}
	for i, ck := range compiled {
		selectCols = append(selectCols,
			fmt.Sprintf("COALESCE(SUM(CASE WHEN (%s) THEN 1 ELSE 0 END), 0) AS raw_hits_%d", ck.RawSQL, i),
			fmt.Sprintf("COALESCE(SUM(CASE WHEN %s THEN 1 ELSE 0 END), 0) AS unwaived_hits_%d", ck.UnwaivedSQL, i),
			fmt.Sprintf("COALESCE(SUM(CASE WHEN (%s) THEN 1 ELSE 0 END), 0) AS exempt_hits_%d", ck.ExemptSQL, i),
		)
	}

	whereClause, err := buildScopeWhereSQL(req.Accounts, req.WindowDays, req.End)
	if err != nil {
		return "", nil, err
	}
	sqlText := fmt.Sprintf("SELECT\n  %s\nFROM %s\nWHERE %s GROUP BY 1,2 ORDER BY 1,2", strings.Join(selectCols, ",\n  "), tableExpr, whereClause)
	return sqlText, compiled, nil
}

// BuildInspectSQL builds the drill-down query for matched calls of a single non-Static Kernel.
func BuildInspectSQL(tableExpr string, req InspectRequest) (string, error) {
	if req.Kernel.Confidence == kernel.ConfidenceStatic {
		return "", nil
	}
	rawPred, err := req.Kernel.RenderMatcherSQL(req.Parameters)
	if err != nil {
		return "", err
	}
	waiverExpr := buildWaiverExclusionSQL(req.Kernel.ID, req.ActiveWaivers)
	waivedCol := "FALSE AS is_waived"
	if waiverExpr != "" {
		waivedCol = fmt.Sprintf("CASE WHEN (%s) THEN TRUE ELSE FALSE END AS is_waived", waiverExpr)
	}
	limit := req.Limit
	if limit <= 0 {
		limit = 25
	}
	scopeWhere, err := buildScopeWhereSQL(req.Accounts, req.WindowDays, req.End)
	if err != nil {
		return "", err
	}
	exempt := scpExemption(req.Kernel, req.ManagementAccount)
	if !req.IncludeExempt {
		rawPred = "(" + rawPred + ") AND NOT (" + exempt + ")"
	}
	return fmt.Sprintf(`SELECT
  COALESCE(eventID, '') AS event_id,
  COALESCE(eventTime, '') AS event_time,
  COALESCE(eventSource, '') AS event_source,
  COALESCE(eventName, '') AS event_name,
  COALESCE(awsRegion, '') AS aws_region,
  COALESCE(recipientAccountId, '') AS account_id,
  COALESCE(userIdentity.type, '') AS principal_type,
  COALESCE(userIdentity.arn, '') AS principal_arn,
  COALESCE(userIdentity.sessionContext.sessionIssuer.arn, '') AS session_issuer_arn,
  COALESCE(sourceIPAddress, '') AS source_ip,
  COALESCE(userAgent, '') AS user_agent,
  COALESCE(requestParameters, '') AS request_parameters,
  %s, (%s) AS aws_exempt
FROM %s
WHERE (%s) AND (%s)
ORDER BY eventTime DESC, eventID DESC
LIMIT %d`, waivedCol, exempt, tableExpr, scopeWhere, rawPred, limit), nil
}

// Only the IAM service-linked path qualifies. A role name or an AWS
// service user agent alone does not imply an exemption.
func scpExemption(k *kernel.Kernel, management string) string {
	if k.Target != kernel.TargetSCP {
		return "FALSE"
	}
	var clauses []string
	for _, field := range []string{"userIdentity.arn", "userIdentity.sessionContext.sessionIssuer.arn"} {
		arn := "COALESCE(" + field + ", '')"
		clauses = append(clauses, fmt.Sprintf("(%[1]s LIKE 'arn:aws%%:iam::____________:role/aws-service-role/%%/%%' AND split_part(%[1]s, '/', 3) LIKE '%%.amazonaws.%%' AND split_part(%[1]s, '/', 4) <> '')", arn))
	}
	if len(management) == 12 && strings.Trim(management, "0123456789") == "" {
		clauses = append(clauses, fmt.Sprintf("COALESCE(userIdentity.accountId, split_part(userIdentity.sessionContext.sessionIssuer.arn, ':', 5), split_part(userIdentity.arn, ':', 5), '') = '%s'", management))
	}
	return strings.Join(clauses, " OR ")
}

func buildScopeWhereSQL(accounts []string, days int, end time.Time) (string, error) {
	start, end, err := window(days, end)
	if err != nil {
		return "", err
	}
	// Both engines support millisecond UTC timestamps. Preserve the current
	// second when the scan starts just after an event with whole-second time.
	const layout = "2006-01-02 15:04:05.999"
	const eventTimestamp = "TRY_CAST(substr(replace(replace(eventTime,'T',' '),'Z',''),1,23) AS TIMESTAMP)"
	scope := fmt.Sprintf("%s >= TIMESTAMP '%s' AND %s < TIMESTAMP '%s'", eventTimestamp, start.Format(layout), eventTimestamp, end.Format(layout))
	var clean []string
	for _, a := range accounts {
		trimmed := strings.TrimSpace(a)
		if trimmed != "" {
			clean = append(clean, "'"+strings.ReplaceAll(trimmed, "'", "''")+"'")
		}
	}
	if len(clean) == 0 {
		return scope, nil
	}
	return scope + " AND recipientAccountId IN (" + strings.Join(clean, ", ") + ")", nil
}

func buildWaiverExclusionSQL(kernelID string, waivers []ActiveWaiverFilter) string {
	var clauses []string
	for _, w := range waivers {
		if !strings.EqualFold(w.KernelID, kernelID) {
			continue
		}
		var pMatches []string
		for _, p := range w.Principals {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			likePat := iamGlobToSQLLike(p)
			pMatches = append(pMatches, fmt.Sprintf(
				"(COALESCE(userIdentity.arn, '') LIKE '%s' ESCAPE '\\' OR COALESCE(userIdentity.sessionContext.sessionIssuer.arn, '') LIKE '%s' ESCAPE '\\')",
				likePat, likePat,
			))
		}
		if len(pMatches) == 0 {
			continue
		}
		clause := "(" + strings.Join(pMatches, " OR ") + ")"
		if len(w.Accounts) > 0 {
			var accs []string
			for _, a := range w.Accounts {
				a = strings.TrimSpace(a)
				if a != "" {
					accs = append(accs, "'"+strings.ReplaceAll(a, "'", "''")+"'")
				}
			}
			if len(accs) > 0 {
				clause = fmt.Sprintf("(%s AND recipientAccountId IN (%s))", clause, strings.Join(accs, ", "))
			}
		}
		clauses = append(clauses, clause)
	}
	if len(clauses) == 0 {
		return ""
	}
	return strings.Join(clauses, " OR ")
}

func iamGlobToSQLLike(glob string) string {
	var b strings.Builder
	for _, r := range glob {
		switch r {
		case '\'':
			b.WriteString("''")
		case '\\':
			b.WriteString(`\\`)
		case '%':
			b.WriteString(`\%`)
		case '_':
			b.WriteString(`\_`)
		case '*':
			b.WriteRune('%')
		case '?':
			b.WriteRune('_')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// AssembleReport applies strict telemetry-honesty rules to construct verdicts, clean batch, and conflict decision cards.
func AssembleReport(querySQL string, cov CoverageProvenance, kernels []*kernel.Kernel, counts map[string][2]int, samples map[string][]HitEvent) *SimulationReport {
	rep := &SimulationReport{
		QuerySQL: querySQL,
		Coverage: cov,
	}

	for _, k := range kernels {
		pair := counts[k.ID]
		rawHits := pair[0]
		unwaivedHits := pair[1]
		waivedHits := rawHits - unwaivedHits
		if waivedHits < 0 {
			waivedHits = 0
		}
		hits := samples[k.ID]
		topPrincipals := uniquePrincipals(hits)

		verdict, reason := evaluateVerdict(k.Confidence, rawHits, unwaivedHits, cov.Verified)
		kr := KernelResult{
			KernelID:        k.ID,
			Title:           k.Title,
			Target:          k.Target,
			Confidence:      k.Confidence,
			ByteCost:        k.ByteCost,
			RawHits:         rawHits,
			WaivedHits:      waivedHits,
			UnwaivedHits:    unwaivedHits,
			Verdict:         verdict,
			VerdictReason:   reason,
			KnownFootguns:   k.KnownFootguns,
			RolloutPlaybook: k.RolloutPlaybook,
			SampleHits:      hits,
			TopPrincipals:   topPrincipals,
		}
		rep.Results = append(rep.Results, kr)

		if cov.Verified && (verdict == VerdictNoImpact || (verdict == VerdictWaived && k.Confidence == kernel.ConfidenceExact)) {
			rep.CleanBatch = append(rep.CleanBatch, kr)
		} else {
			rep.ConflictCards = append(rep.ConflictCards, buildDecisionCard(kr))
		}
	}

	totalCards := len(rep.ConflictCards)
	for i := range rep.ConflictCards {
		rep.ConflictCards[i].CardIndex = i + 1
		rep.ConflictCards[i].TotalCards = totalCards
	}
	return rep
}

func evaluateVerdict(conf kernel.Confidence, rawHits, unwaivedHits int, coverageVerified bool) (Verdict, string) {
	switch conf {
	case kernel.ConfidenceStatic:
		return VerdictManualReview, "Static guardrail cannot be simulated from CloudTrail management logs; manual transport/client review required."
	case kernel.ConfidencePartial:
		if unwaivedHits > 0 {
			return VerdictImpacted, fmt.Sprintf("%d historical request(s) matched (Partial matcher: review launch/resource defaults as well).", unwaivedHits)
		}
		if rawHits > 0 {
			return VerdictNeedsReview, fmt.Sprintf("All %d observed match(es) are covered by active waivers, but Partial confidence still requires reviewing unlogged defaults.", rawHits)
		}
		return VerdictNeedsReview, "0 CloudTrail hits observed, but Partial confidence cannot guarantee zero impact (check unlogged defaults/context in playbook)."
	case kernel.ConfidenceExact:
		if unwaivedHits > 0 {
			return VerdictImpacted, fmt.Sprintf("%d historical request(s) would have been denied.", unwaivedHits)
		}
		if rawHits > 0 {
			if !coverageVerified {
				return VerdictInsufficientCoverage, "All observed matches are waived. The rest of the requested window remains unverified."
			}
			return VerdictWaived, fmt.Sprintf("All %d historical match(es) are covered by active time-bound waivers.", rawHits)
		}
		if !coverageVerified {
			return VerdictInsufficientCoverage, "0 matches observed, but CloudTrail coverage for all target accounts/window is incomplete."
		}
		return VerdictNoImpact, "No matching requests observed in the covered window. Future impact is unknown."
	default:
		return VerdictManualReview, "Unknown confidence rating."
	}
}

func buildDecisionCard(kr KernelResult) DecisionCard {
	var options []DecisionOption
	if kr.Verdict == VerdictInsufficientCoverage {
		options = []DecisionOption{
			{Number: 1, Action: "defer", Label: "Defer pending delivery evidence", Description: "Revisit when the requested accounts and interval are covered."},
			{Number: 2, Action: "fix_or_accept", Label: "Include in the proposal with a coverage warning", Description: "Acknowledge the gap for review only. Deployment remains unverified."},
		}
	} else if kr.UnwaivedHits > 0 {
		options = []DecisionOption{
			{
				Number:      1,
				Action:      "waive",
				Label:       "Grant a 30-day temporary waiver",
				Description: "Exempt the matched IAM principal(s) with a Git-tracked YAML expiry date so the guardrail can ship today.",
			},
			{
				Number:      2,
				Action:      "fix_or_accept",
				Label:       "Fix offending IaC / enforce anyway",
				Description: "Keep this guardrail enabled without a waiver after remediating the caller in code.",
			},
			{
				Number:      3,
				Action:      "defer",
				Label:       "Defer guardrail for this stage",
				Description: "Skip this Kernel in the current target OU and revisit in the next rollout stage.",
			},
		}
	} else {
		options = []DecisionOption{
			{
				Number:      1,
				Action:      "fix_or_accept",
				Label:       "Confirm playbook review & enable guardrail",
				Description: "I checked the known footguns/defaults for this target OU; include this guardrail in the compiled policy.",
			},
			{
				Number:      2,
				Action:      "waive",
				Label:       "Add a precautionary 30-day waiver",
				Description: "Exempt a specific legacy principal for 30 days while enabling the guardrail for everyone else.",
			},
			{
				Number:      3,
				Action:      "defer",
				Label:       "Defer guardrail for this stage",
				Description: "Skip this Kernel in the current target OU for now.",
			},
		}
	}

	return DecisionCard{
		KernelID:            kr.KernelID,
		Title:               kr.Title,
		Target:              string(kr.Target),
		Confidence:          string(kr.Confidence),
		Verdict:             kr.Verdict,
		Summary:             kr.VerdictReason,
		UnwaivedHits:        kr.UnwaivedHits,
		SuggestedPrincipals: kr.TopPrincipals,
		SampleHits:          kr.SampleHits,
		KnownFootguns:       kr.KnownFootguns,
		Options:             options,
	}
}

func uniquePrincipals(hits []HitEvent) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range hits {
		if h.Waived {
			continue
		}
		p := strings.TrimSpace(h.EffectiveIAMPrincipal())
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}
