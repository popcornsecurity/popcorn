package kernel

import (
	"strings"
	"testing"
)

func TestParseKernelStrictValidation(t *testing.T) {
	badByteCost := `---
id: aws/test-bad
title: Bad Byte Cost
provider: aws
target: scp
category: identity
confidence: Exact
severity: high
byte_cost: 10
---
# Bad Byte Cost

Summary line.

## Policy Statement
` + "```json policy\n{\"Effect\":\"Deny\",\"Action\":\"s3:DeleteBucket\",\"Resource\":\"*\"}\n```\n" + `
## Dry-Run Matcher
` + "```sql matcher\nerrorCode IS NULL AND eventName = 'DeleteBucket'\n```\n" + `
## Rollout Playbook
- Test notes.
`
	_, err := ParseKernel(badByteCost, "bad/SKILL.md")
	if err == nil || !strings.Contains(err.Error(), "declared byte_cost") {
		t.Fatalf("expected byte_cost mismatch error, got %v", err)
	}

	badConfidence := `---
id: aws/test-bad-conf
title: Bad Confidence
provider: aws
target: rcp
category: data
confidence: UnknownConf
severity: high
byte_cost: 65
---
# Bad Confidence

Summary.

## Policy Statement
` + "```json policy\n{\"Effect\":\"Deny\",\"Principal\":\"*\",\"Action\":\"sqs:*\",\"Resource\":\"*\"}\n```\n" + `
## Rollout Playbook
- Test notes.
`
	_, err = ParseKernel(badConfidence, "badconf/SKILL.md")
	if err == nil || !strings.Contains(err.Error(), "invalid confidence") {
		t.Fatalf("expected invalid confidence error, got %v", err)
	}
}
