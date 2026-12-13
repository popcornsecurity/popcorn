package awsorg

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	types "github.com/aws/aws-sdk-go-v2/service/athena/types"
	"github.com/popcornsecurity/popcorn/internal/config"
)

var sqlName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z_0-9]*$`)

// AthenaCandidates performs metadata calls only. Never run SQL or send results
// to a discovered bucket until the user has selected that destination.
func AthenaCandidates(ctx context.Context, logs config.LogConfig, options config.AthenaConfig) ([]config.AthenaConfig, error) {
	opts := []func(*awsconfig.LoadOptions) error{awsconfig.WithRegion(logs.AWSRegion)}
	if logs.AWSProfile != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(logs.AWSProfile))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	c := athena.NewFromConfig(cfg)
	if options.WorkGroup == "" {
		options.WorkGroup = "primary"
	}
	group, err := c.GetWorkGroup(ctx, &athena.GetWorkGroupInput{WorkGroup: &options.WorkGroup})
	if err != nil {
		return nil, err
	}
	if group.WorkGroup == nil || group.WorkGroup.State == "DISABLED" {
		return nil, fmt.Errorf("Athena workgroup is unavailable")
	}
	if g := group.WorkGroup.Configuration; g != nil && g.ResultConfiguration != nil {
		if options.OutputS3URI == "" || aws.ToBool(g.EnforceWorkGroupConfiguration) {
			options.OutputS3URI = aws.ToString(g.ResultConfiguration.OutputLocation)
		}
	}
	catalog := aws.String("AwsDataCatalog")
	var names []string
	if options.Database != "" {
		names = []string{options.Database}
	} else {
		pages := athena.NewListDatabasesPaginator(c, &athena.ListDatabasesInput{CatalogName: catalog})
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, db := range page.DatabaseList {
				names = append(names, aws.ToString(db.Name))
			}
		}
	}
	results := []config.AthenaConfig{}
	for _, name := range names {
		if !sqlName.MatchString(name) {
			continue
		}
		pages := athena.NewListTableMetadataPaginator(c, &athena.ListTableMetadataInput{CatalogName: catalog, DatabaseName: aws.String(name)})
		for pages.HasMorePages() {
			page, err := pages.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, meta := range page.TableMetadataList {
				table := aws.ToString(meta.Name)
				if options.Table != "" && options.Table != table || !sqlName.MatchString(table) || !compatible(meta) {
					continue
				}
				candidate := options
				candidate.Database = name
				candidate.Table = table
				results = append(results, candidate)
			}
		}
	}
	return results, nil
}

func compatible(table types.TableMetadata) bool {
	cols := map[string]string{}
	for _, col := range table.Columns {
		cols[strings.ToLower(aws.ToString(col.Name))] = strings.ToLower(aws.ToString(col.Type))
	}
	for _, name := range []string{"eventtime", "eventid", "eventname", "eventsource", "recipientaccountid", "awsregion", "errorcode", "sourceipaddress", "useragent", "requestparameters", "additionaleventdata", "tlsdetails"} {
		if cols[name] != "string" && cols[name] != "varchar" {
			return false
		}
	}
	for _, part := range []string{"sessionissuer", "sessioncontext", "arn", "type", "accountid"} {
		if !strings.Contains(cols["useridentity"], part) {
			return false
		}
	}
	return true
}
