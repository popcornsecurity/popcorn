package kernel

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// ParseKernel strictly parses and validates a Popcorn Kernel SKILL.md document.
func ParseKernel(raw string, sourcePath string) (*Kernel, error) {
	fmRaw, body, err := splitFrontmatter(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", sourcePath, err)
	}

	var fm Frontmatter
	dec := yaml.NewDecoder(strings.NewReader(fmRaw))
	dec.KnownFields(true)
	if err := dec.Decode(&fm); err != nil {
		return nil, fmt.Errorf("%s: parse frontmatter: %w", sourcePath, err)
	}

	if fm.TelemetryAlt != nil && fm.Telemetry.ManagementEvents == "" && len(fm.Telemetry.DataEvents) == 0 && !fm.Telemetry.GlobalEvents {
		fm.Telemetry = *fm.TelemetryAlt
	}
	fm.TelemetryAlt = nil
	if len(fm.PrefilterAlt) > 0 && len(fm.Prefilter) == 0 {
		fm.Prefilter = fm.PrefilterAlt
	}
	fm.PrefilterAlt = nil

	if fm.SchemaVersion == 0 {
		fm.SchemaVersion = 1
	}
	if strings.TrimSpace(fm.Provider) == "" {
		return nil, fmt.Errorf("%s: missing provider", sourcePath)
	}
	if !fm.Target.Valid() {
		return nil, fmt.Errorf("%s: invalid target %q (must be scp or rcp)", sourcePath, fm.Target)
	}
	if !fm.Confidence.Valid() {
		return nil, fmt.Errorf("%s: invalid confidence %q (must be Exact, Partial, or Static)", sourcePath, fm.Confidence)
	}
	if strings.TrimSpace(fm.Title) == "" {
		return nil, fmt.Errorf("%s: missing title", sourcePath)
	}
	if strings.TrimSpace(fm.Category) == "" {
		return nil, fmt.Errorf("%s: missing category", sourcePath)
	}
	if strings.TrimSpace(fm.Severity) == "" {
		return nil, fmt.Errorf("%s: missing severity", sourcePath)
	}

	shortSlug, canonicalID, fullID, err := normalizeIdentifiers(fm.Provider, string(fm.Target), fm.ID, fm.Slug)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", sourcePath, err)
	}
	fm.ID = canonicalID
	fm.Slug = canonicalID

	blocks, sections := extractMarkdownStructure(body)

	if strings.TrimSpace(fm.Summary) == "" {
		fm.Summary = extractLeadParagraph(body)
	}

	policyRaw, ok := blocks["json policy"]
	if !ok {
		policyRaw, ok = blocks["json popcorn-policy"]
	}
	if !ok {
		return nil, fmt.Errorf("%s: missing ```json policy``` fenced block", sourcePath)
	}

	var compactBuf bytes.Buffer
	if err := json.Compact(&compactBuf, []byte(policyRaw)); err != nil {
		return nil, fmt.Errorf("%s: invalid policy JSON: %w", sourcePath, err)
	}
	minified := compactBuf.String()
	actualBytes := len([]byte(minified))
	if fm.ByteCost != actualBytes {
		return nil, fmt.Errorf("%s: declared byte_cost (%d) does not match minified source policy UTF-8 length (%d)", sourcePath, fm.ByteCost, actualBytes)
	}

	var rawPolicyNode any
	if err := json.Unmarshal([]byte(minified), &rawPolicyNode); err != nil {
		return nil, fmt.Errorf("%s: policy JSON must be an IAM statement object or array: %w", sourcePath, err)
	}
	var parsedStmts []map[string]any
	switch node := rawPolicyNode.(type) {
	case map[string]any:
		parsedStmts = []map[string]any{node}
	case []any:
		if len(node) == 0 {
			return nil, fmt.Errorf("%s: policy JSON statement array cannot be empty", sourcePath)
		}
		for _, item := range node {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s: policy JSON array elements must be IAM statement objects", sourcePath)
			}
			parsedStmts = append(parsedStmts, m)
		}
	default:
		return nil, fmt.Errorf("%s: policy JSON must be an object or array of objects", sourcePath)
	}
	for _, st := range parsedStmts {
		if err := validateRawStatement(st, fm.Target); err != nil {
			return nil, fmt.Errorf("%s: %w", sourcePath, err)
		}
	}

	matcherRaw, hasMatcher := blocks["sql matcher"]
	if !hasMatcher {
		matcherRaw, hasMatcher = blocks["sql popcorn-matcher"]
	}
	matcherRaw = strings.TrimSpace(matcherRaw)

	if fm.Confidence != ConfidenceStatic {
		if !hasMatcher || matcherRaw == "" {
			return nil, fmt.Errorf("%s: %s kernel must include a non-empty ```sql matcher``` fenced block", sourcePath, fm.Confidence)
		}
	}

	playbook := strings.TrimSpace(sections["Rollout Playbook"])
	if playbook == "" {
		return nil, fmt.Errorf("%s: missing ## Rollout Playbook section", sourcePath)
	}

	return &Kernel{
		Frontmatter:      fm,
		ShortSlug:        shortSlug,
		FullID:           fullID,
		RawMarkdown:      raw,
		RawPolicyJSON:    strings.TrimSpace(policyRaw),
		MinifiedPolicy:   minified,
		RawMatcherSQL:    matcherRaw,
		RolloutPlaybook:  playbook,
		SourcePath:       sourcePath,
		ParsedStatements: parsedStmts,
	}, nil
}

func validateRawStatement(stmt map[string]any, target TargetType) error {
	effect, _ := stmt["Effect"].(string)
	if effect != "Deny" {
		return fmt.Errorf("policy Effect must be \"Deny\", got %q", effect)
	}
	_, hasAction := stmt["Action"]
	_, hasNotAction := stmt["NotAction"]
	if !hasAction && !hasNotAction {
		return errors.New("policy statement must define Action or NotAction")
	}
	if _, hasResource := stmt["Resource"]; !hasResource {
		return errors.New("policy statement must define Resource")
	}
	if target == TargetRCP {
		if _, hasPrincipal := stmt["Principal"]; !hasPrincipal {
			return errors.New("RCP policy statement must define Principal")
		}
	}
	return nil
}

// These identifiers also become individual directory names in a Hub export.
var catalogName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*$`)

func normalizeIdentifiers(provider, target, id, slug string) (shortSlug, canonicalID, fullID string, err error) {
	candidate := strings.TrimSpace(slug)
	if candidate == "" {
		candidate = strings.TrimSpace(id)
	}
	if candidate == "" {
		return "", "", "", errors.New("missing kernel id")
	}
	prefixSlash := provider + "/"
	prefixHyphen := provider + "-" + target + "-"
	switch {
	case strings.HasPrefix(candidate, prefixSlash):
		shortSlug = strings.TrimPrefix(candidate, prefixSlash)
	case strings.HasPrefix(candidate, prefixHyphen):
		shortSlug = strings.TrimPrefix(candidate, prefixHyphen)
	default:
		shortSlug = candidate
	}
	shortSlug = strings.TrimSpace(shortSlug)
	if !catalogName.MatchString(provider) || !catalogName.MatchString(shortSlug) {
		return "", "", "", fmt.Errorf("invalid kernel identifier %q", candidate)
	}
	canonicalID = provider + "/" + shortSlug
	fullID = provider + "-" + target + "-" + shortSlug
	return shortSlug, canonicalID, fullID, nil
}

func splitFrontmatter(raw string) (string, string, error) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	if !strings.HasPrefix(normalized, "---\n") {
		return "", "", errors.New("SKILL.md must begin with YAML frontmatter (---)")
	}
	rest := normalized[4:]
	endIdx := strings.Index(rest, "\n---\n")
	if endIdx < 0 {
		if strings.HasSuffix(rest, "\n---") {
			return rest[:len(rest)-4], "", nil
		}
		return "", "", errors.New("unclosed YAML frontmatter (missing ---)")
	}
	return rest[:endIdx], rest[endIdx+5:], nil
}

func extractMarkdownStructure(body string) (map[string]string, map[string]string) {
	blocks := map[string]string{}
	sections := map[string]string{}

	lines := strings.Split(body, "\n")
	var inFence bool
	var fenceTag string
	var fenceBuf []string

	var currentSection string
	var sectionBuf []string

	flushSection := func() {
		if currentSection != "" {
			sections[currentSection] = strings.TrimSpace(strings.Join(sectionBuf, "\n"))
		}
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inFence && strings.HasPrefix(trimmed, "```") {
			inFence = true
			fenceTag = strings.Join(strings.Fields(strings.TrimPrefix(trimmed, "```")), " ")
			fenceBuf = nil
			if currentSection != "" {
				sectionBuf = append(sectionBuf, line)
			}
			continue
		}
		if inFence {
			if currentSection != "" {
				sectionBuf = append(sectionBuf, line)
			}
			if trimmed == "```" {
				if fenceTag != "" {
					blocks[fenceTag] = strings.Join(fenceBuf, "\n")
				}
				inFence = false
				fenceTag = ""
				fenceBuf = nil
			} else {
				fenceBuf = append(fenceBuf, line)
			}
			continue
		}
		if strings.HasPrefix(trimmed, "## ") {
			flushSection()
			currentSection = strings.TrimSpace(strings.TrimPrefix(trimmed, "## "))
			sectionBuf = nil
			continue
		}
		if currentSection != "" {
			sectionBuf = append(sectionBuf, line)
		}
	}
	flushSection()
	return blocks, sections
}

func extractLeadParagraph(body string) string {
	lines := strings.Split(body, "\n")
	var para []string
	seenH1 := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## ") {
			break
		}
		if strings.HasPrefix(trimmed, "# ") {
			seenH1 = true
			continue
		}
		if !seenH1 && len(para) == 0 && trimmed == "" {
			continue
		}
		if trimmed == "" {
			if len(para) > 0 {
				break
			}
			continue
		}
		if strings.HasPrefix(trimmed, "```") {
			break
		}
		para = append(para, trimmed)
	}
	return strings.Join(para, " ")
}
