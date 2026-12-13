package terraform

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/popcornsecurity/popcorn/internal/compiler"
)

type RenderOptions struct {
	WithAlerting bool
	SNSTopicARN  string
}

type LockManifest struct {
	SchemaVersion        int                             `json:"schema_version"`
	Generator            string                          `json:"generator"`
	TargetID             string                          `json:"target_id"`
	AWSTargetID          string                          `json:"aws_target_id"`
	BreakGlassPrincipals []string                        `json:"break_glass_principals"`
	BreakGlassVerified   bool                            `json:"break_glass_verified"`
	SCPSlotsUsed         int                             `json:"scp_slots_used"`
	SCPSlotsAvailable    int                             `json:"scp_slots_available"`
	RCPSlotsUsed         int                             `json:"rcp_slots_used"`
	RCPSlotsAvailable    int                             `json:"rcp_slots_available"`
	TotalBytesUsed       int                             `json:"total_bytes_used"`
	AppliedWaivers       []compiler.AppliedWaiverSummary `json:"applied_waivers,omitempty"`
	Policies             []LockPolicyEntry               `json:"policies"`
	Files                map[string]string               `json:"files"` // relative path -> sha256
}

type LockPolicyEntry struct {
	Name            string   `json:"name"`
	FileName        string   `json:"file_name"`
	PolicyType      string   `json:"policy_type"`
	KernelIDs       []string `json:"kernel_ids"`
	ByteLength      int      `json:"byte_length"`
	MaxPayloadBytes int      `json:"max_payload_bytes"`
	MaxAWSBytes     int      `json:"max_aws_bytes"`
	HeadroomLeft    int      `json:"headroom_left"`
	SHA256          string   `json:"sha256"`
}

// RenderModule produces a deterministic in-memory map of relative file paths to file contents
// for Terraform / OpenTofu review and CI check verification.
func RenderModule(compiled *compiler.CompileOutput, opts RenderOptions) (map[string][]byte, error) {
	files := make(map[string][]byte)

	files["versions.tf"] = []byte(`terraform {
  required_version = ">= 1.3.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.75.0"
    }
  }
}
`)

	// Write minified policy JSON files (AWS Organizations enforces byte budget on exact policy string)
	for _, p := range compiled.Policies {
		files[p.FileName] = []byte(p.MinifiedJSON)
	}

	files["policies.tf"] = []byte(renderPoliciesTF(compiled))
	files["attachments.tf"] = []byte(renderAttachmentsTF(compiled))

	if opts.WithAlerting {
		files["alerting.tf"] = []byte(renderAlertingTF(compiled, opts.SNSTopicARN))
	}

	// Build deterministic popcorn.lock.json hashing all generated artifacts
	fileHashes := make(map[string]string, len(files))
	var sortedPaths []string
	for rel := range files {
		sortedPaths = append(sortedPaths, rel)
	}
	sort.Strings(sortedPaths)
	for _, rel := range sortedPaths {
		sum := sha256.Sum256(files[rel])
		fileHashes[rel] = hex.EncodeToString(sum[:])
	}

	lockPolicies := make([]LockPolicyEntry, 0, len(compiled.Policies))
	for _, p := range compiled.Policies {
		lockPolicies = append(lockPolicies, LockPolicyEntry{
			Name:            p.Name,
			FileName:        p.FileName,
			PolicyType:      p.PolicyType,
			KernelIDs:       p.KernelIDs,
			ByteLength:      p.ByteLength,
			MaxPayloadBytes: p.MaxPayloadBytes,
			MaxAWSBytes:     p.MaxAWSBytes,
			HeadroomLeft:    p.HeadroomLeft,
			SHA256:          p.SHA256,
		})
	}

	lock := LockManifest{
		SchemaVersion:        1,
		Generator:            "popcorn",
		TargetID:             compiled.TargetID,
		AWSTargetID:          compiled.AWSTargetID,
		BreakGlassPrincipals: compiled.BreakGlassPrincipals,
		BreakGlassVerified:   compiled.BreakGlassVerified,
		SCPSlotsUsed:         compiled.SCPSlotsUsed,
		SCPSlotsAvailable:    compiled.SCPSlotsAvailable,
		RCPSlotsUsed:         compiled.RCPSlotsUsed,
		RCPSlotsAvailable:    compiled.RCPSlotsAvailable,
		TotalBytesUsed:       compiled.TotalBytesUsed,
		AppliedWaivers:       compiled.AppliedWaivers,
		Policies:             lockPolicies,
		Files:                fileHashes,
	}
	lockRaw, err := json.MarshalIndent(lock, "", "  ")
	if err != nil {
		return nil, err
	}
	files["popcorn.lock.json"] = append(lockRaw, '\n')

	return files, nil
}

// WriteModule writes the rendered Terraform module deterministically to outDir, removing stale managed policy files.
func WriteModule(outDir string, files map[string][]byte) ([]string, error) {
	if err := os.MkdirAll(filepath.Join(outDir, "policies"), 0o755); err != nil {
		return nil, err
	}

	// Remove only unchanged artifacts owned by the previous generation.
	// An existing checkout may contain unrelated policies or alerting.
	var previous LockManifest
	raw, err := os.ReadFile(filepath.Join(outDir, "popcorn.lock.json"))
	if err == nil && json.Unmarshal(raw, &previous) == nil && previous.Generator == "popcorn" {
		for rel, expectedHash := range previous.Files {
			if _, keep := files[rel]; keep {
				continue
			}
			if !filepath.IsLocal(rel) || (rel != "alerting.tf" && (filepath.Dir(rel) != "policies" || !strings.HasSuffix(rel, ".json"))) {
				continue
			}
			path := filepath.Join(outDir, rel)
			data, err := os.ReadFile(path)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if fmt.Sprintf("%x", sha256.Sum256(data)) != expectedHash {
				return nil, fmt.Errorf("review modified artifact before removal: %s", rel)
			}
			if err := os.Remove(path); err != nil {
				return nil, err
			}
		}
	}

	var written []string
	for rel := range files {
		written = append(written, rel)
	}
	sort.Strings(written)

	for _, rel := range written {
		dest := filepath.Join(outDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(dest, files[rel], 0o644); err != nil {
			return nil, err
		}
	}
	return written, nil
}

// CheckModule verifies that outDir on disk matches the expected rendered Terraform files byte-for-byte.
func CheckModule(outDir string, expected map[string][]byte) ([]string, error) {
	var diffs []string
	var paths []string
	for rel := range expected {
		paths = append(paths, rel)
	}
	sort.Strings(paths)

	for _, rel := range paths {
		diskPath := filepath.Join(outDir, filepath.FromSlash(rel))
		actual, err := os.ReadFile(diskPath)
		if err != nil {
			diffs = append(diffs, fmt.Sprintf("missing or unreadable %s", rel))
			continue
		}
		if !bytes.Equal(actual, expected[rel]) {
			diffs = append(diffs, fmt.Sprintf("out-of-sync content in %s", rel))
		}
	}

	entries, _ := os.ReadDir(filepath.Join(outDir, "policies"))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			rel := "policies/" + e.Name()
			if _, ok := expected[rel]; !ok {
				diffs = append(diffs, fmt.Sprintf("unexpected stale policy file %s", rel))
			}
		}
	}
	return diffs, nil
}

func renderPoliciesTF(compiled *compiler.CompileOutput) string {
	var b strings.Builder
	b.WriteString("# Code generated deterministically by Popcorn. Review via Git PR before applying.\n\n")
	for i, p := range compiled.Policies {
		if i > 0 {
			b.WriteString("\n")
		}
		desc := fmt.Sprintf("Popcorn %s for %s (%d Kernels, %d/%d bytes)",
			strings.ToUpper(string(p.TargetKind)), compiled.TargetName, len(p.KernelIDs), p.ByteLength, p.MaxAWSBytes)
		b.WriteString(fmt.Sprintf(`resource "aws_organizations_policy" "%s" {
  name        = %q
  description = %q
  type        = %q
  content     = file("${path.module}/%s")
}
`, p.ResourceSlug, p.Name, desc, p.PolicyType, p.FileName))
	}
	return b.String()
}

func renderAttachmentsTF(compiled *compiler.CompileOutput) string {
	var b strings.Builder
	b.WriteString("# Code generated deterministically by Popcorn. Attaches packed policies to target OU/Account.\n\n")
	b.WriteString(fmt.Sprintf(`variable "target_id" {
  description = "AWS Organizations target ID (%s)"
  type        = string
  default     = %q
}
`, compiled.TargetName, compiled.AWSTargetID))

	for _, p := range compiled.Policies {
		b.WriteString(fmt.Sprintf(`
resource "aws_organizations_policy_attachment" "%s_attach" {
  policy_id = aws_organizations_policy.%s.id
  target_id = var.target_id
}
`, p.ResourceSlug, p.ResourceSlug))
	}
	return b.String()
}

func renderAlertingTF(compiled *compiler.CompileOutput, snsTopicARN string) string {
	slug := strings.ReplaceAll(strings.ToLower(compiled.TargetID), "-", "_")
	var b strings.Builder
	b.WriteString("# Optional EventBridge real-time AccessDenied alerting module generated by Popcorn.\n\n")
	if strings.TrimSpace(snsTopicARN) == "" {
		b.WriteString(fmt.Sprintf(`resource "aws_sns_topic" "popcorn_%s_denies" {
  name = "popcorn-%s-access-denied-alerts"
}
`, slug, compiled.TargetID))
		snsRef := fmt.Sprintf("aws_sns_topic.popcorn_%s_denies.arn", slug)
		b.WriteString(renderEventBridgeRuleAndTarget(slug, compiled.TargetID, snsRef))
	} else {
		b.WriteString(renderEventBridgeRuleAndTarget(slug, compiled.TargetID, fmt.Sprintf("%q", snsTopicARN)))
	}
	return b.String()
}

func renderEventBridgeRuleAndTarget(slug, targetID, snsExpr string) string {
	return fmt.Sprintf(`
resource "aws_cloudwatch_event_rule" "popcorn_%s_access_denied" {
  name        = "popcorn-%s-guardrail-denies"
  description = "Alerts on real-time CloudTrail AccessDenied blocks enforced by AWS Organizations guardrails"

  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    "detail" = {
      "errorCode" = ["AccessDenied", "AccessDeniedException", "Client.UnauthorizedOperation"]
    }
  })
}

resource "aws_cloudwatch_event_target" "popcorn_%s_sns" {
  rule      = aws_cloudwatch_event_rule.popcorn_%s_access_denied.name
  target_id = "PopcornAccessDeniedSNS"
  arn       = %s
}
`, slug, targetID, slug, slug, snsExpr)
}

// WaiverExpiryGitHubActionYAML returns an optional GitHub Actions workflow that enforces waiver expiration and recompiles policies via PR/CI check.
func WaiverExpiryGitHubActionYAML() string {
	return `name: Popcorn Guardrail & Waiver Lifecycle

on:
  pull_request:
    paths:
      - "popcorn.yaml"
      - "waivers/**"
      - "popcorn_guardrails/**"
  schedule:
    - cron: "0 8 * * *"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  verify-guardrails:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version: "1.27.5"
          cache: false
      - name: Install Popcorn
        run: go install github.com/popcornsecurity/popcorn/cmd/popcorn@v0.2.3
      - name: Validate active waivers & fail on unpruned expired waivers
        run: popcorn waivers validate --strict
      - name: Verify deterministic Terraform output matches compiled guardrails
        run: popcorn compile --check
`
}
