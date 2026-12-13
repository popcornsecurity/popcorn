package terraform

import (
	"strings"
	"testing"
)

func TestAthenaSetupScopesOrganizationTrail(t *testing.T) {
	source := "s3://org-bucket/prefix/AWSLogs/o-example/{account}/CloudTrail/*/*/*/*/*.json.gz"
	hcl, err := AthenaSetup(source, []string{"999988887777", "111122223333"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"111122223333,999988887777", "s3://org-bucket/prefix/AWSLogs/o-example/$${logaccount}/CloudTrail/", "block_public_policy", "SSE_S3", "tlsdetails", "sessionissuer", "aws_athena_workgroup"} {
		if !strings.Contains(hcl, s) {
			t.Errorf("missing %s", s)
		}
	}
	for _, s := range []string{"", "/tmp/export.json", "s3://bucket/**", "s3://bucket/\"/{account}/CloudTrail/"} {
		if _, err := AthenaSetup(s, []string{"111122223333"}); err == nil {
			t.Fatal("invalid source", s)
		}
	}
	if _, err := AthenaSetup(source, nil); err == nil {
		t.Fatal("no accounts")
	}
	if _, err := AthenaSetup(source, []string{"*"}); err == nil {
		t.Fatal("invalid account")
	}
}
