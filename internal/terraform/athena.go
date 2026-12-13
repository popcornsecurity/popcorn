package terraform

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// AthenaSetup is a proposal only. Use an existing organization's CloudTrail
// prefix and project just the member accounts selected by the user.
func AthenaSetup(source string, accounts []string) (string, error) {
	base, _, ok := strings.Cut(source, "/{account}/CloudTrail/")
	if !ok || !regexp.MustCompile(`^s3://[a-z0-9.-]+/[A-Za-z0-9_./-]+$`).MatchString(base) {
		return "", fmt.Errorf("a discovered CloudTrail S3 prefix is required")
	}
	if len(accounts) == 0 {
		return "", fmt.Errorf("no member accounts selected")
	}
	ids := append([]string(nil), accounts...)
	sort.Strings(ids)
	for _, id := range ids {
		if len(id) != 12 || strings.Trim(id, "0123456789") != "" {
			return "", fmt.Errorf("invalid account ID")
		}
	}
	return fmt.Sprintf(`# Proposed by Popcorn. Uses the AWS provider of the selected Terraform root.
resource "aws_s3_bucket" "popcorn_results" {
  bucket_prefix = "popcorn-athena-"
}

resource "aws_s3_bucket_public_access_block" "popcorn_results" {
  bucket                  = aws_s3_bucket.popcorn_results.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_athena_workgroup" "popcorn" {
  name = "popcorn"
  configuration {
    enforce_workgroup_configuration = true
    result_configuration {
      output_location = "s3://${aws_s3_bucket.popcorn_results.bucket}/results/"
      encryption_configuration {
        encryption_option = "SSE_S3"
      }
    }
  }
}

resource "aws_glue_catalog_database" "popcorn" {
  name = "popcorn"
}

resource "aws_glue_catalog_table" "popcorn_cloudtrail" {
  name          = "cloudtrail"
  database_name = aws_glue_catalog_database.popcorn.name
  table_type    = "EXTERNAL_TABLE"
  parameters = {
    "projection.enabled"           = "true"
    "projection.logaccount.type"   = "enum"
    "projection.logaccount.values" = "%s"
    "storage.location.template"    = "%s/$${logaccount}/CloudTrail/"
  }
  partition_keys {
    name = "logaccount"
    type = "string"
  }
  storage_descriptor {
    location      = "%s/"
    input_format  = "com.amazon.emr.cloudtrail.CloudTrailInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"
    ser_de_info {
      serialization_library = "org.apache.hive.hcatalog.data.JsonSerDe"
    }
    dynamic "columns" {
      for_each = ["eventversion", "eventid", "eventtime", "eventsource", "eventname", "awsregion", "sourceipaddress", "useragent", "errorcode", "errormessage", "recipientaccountid", "eventtype", "readonly", "requestparameters", "responseelements", "additionaleventdata", "serviceeventdetails", "tlsdetails"]
      content {
        name = columns.value
        type = "string"
      }
    }
    columns {
      name = "useridentity"
      type = "struct<type:string,principalid:string,arn:string,accountid:string,invokedby:string,accesskeyid:string,username:string,sessioncontext:struct<attributes:struct<mfaauthenticated:string,creationdate:string>,sessionissuer:struct<type:string,principalid:string,arn:string,accountid:string,username:string>>>"
    }
    columns {
      name = "managementevent"
      type = "boolean"
    }
    columns {
      name = "resources"
      type = "array<struct<arn:string,accountid:string,type:string>>"
    }
  }
}
`, strings.Join(ids, ","), base, base), nil
}
