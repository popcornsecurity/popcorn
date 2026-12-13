package simulator

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	athenatypes "github.com/aws/aws-sdk-go-v2/service/athena/types"
	"github.com/popcornsecurity/popcorn/internal/kernel"
)

var reSQLIdent = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// AthenaAPI abstracts AWS Athena SDK calls for live execution and deterministic E2E testing.
type AthenaAPI interface {
	StartQueryExecution(ctx context.Context, params *athena.StartQueryExecutionInput, optFns ...func(*athena.Options)) (*athena.StartQueryExecutionOutput, error)
	GetQueryExecution(ctx context.Context, params *athena.GetQueryExecutionInput, optFns ...func(*athena.Options)) (*athena.GetQueryExecutionOutput, error)
	GetQueryResults(ctx context.Context, params *athena.GetQueryResultsInput, optFns ...func(*athena.Options)) (*athena.GetQueryResultsOutput, error)
}

type AthenaBackendConfig struct {
	Database     string
	Table        string
	WorkGroup    string
	OutputS3URI  string
	AWSRegion    string
	AWSProfile   string
	PollInterval time.Duration
	Client       AthenaAPI
}

// AthenaBackend executes single-pass CloudTrail SQL queries in Amazon Athena, writing results to a configured S3 prefix.
type AthenaBackend struct {
	cfg AthenaBackendConfig
}

func NewAthenaBackend(ctx context.Context, cfg AthenaBackendConfig) (*AthenaBackend, error) {
	if !reSQLIdent.MatchString(cfg.Database) {
		return nil, fmt.Errorf("invalid Athena database name %q", cfg.Database)
	}
	if !reSQLIdent.MatchString(cfg.Table) {
		return nil, fmt.Errorf("invalid Athena table name %q", cfg.Table)
	}
	if !strings.HasPrefix(strings.TrimSpace(cfg.OutputS3URI), "s3://") {
		return nil, errors.New("Athena output_s3_uri must be a configured s3:// prefix")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 750 * time.Millisecond
	}
	if cfg.Client == nil {
		var loadOpts []func(*awsconfig.LoadOptions) error
		if cfg.AWSRegion != "" {
			loadOpts = append(loadOpts, awsconfig.WithRegion(cfg.AWSRegion))
		}
		if cfg.AWSProfile != "" {
			loadOpts = append(loadOpts, awsconfig.WithSharedConfigProfile(cfg.AWSProfile))
		}
		awsCfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
		if err != nil {
			return nil, fmt.Errorf("load AWS SDK config for Athena: %w", err)
		}
		cfg.Client = athena.NewFromConfig(awsCfg)
	}
	return &AthenaBackend{cfg: cfg}, nil
}

func (b *AthenaBackend) Name() string {
	return "athena"
}

func (b *AthenaBackend) tableRef() string {
	return fmt.Sprintf("%s.%s", b.cfg.Database, b.cfg.Table)
}

func (b *AthenaBackend) Simulate(ctx context.Context, req SimulateRequest) (*SimulationReport, error) {
	_, end, err := window(req.WindowDays, req.End)
	if err != nil {
		return nil, err
	}
	req.End = end
	querySQL, compiled, err := BuildSinglePassSQL(b.tableRef(), req)
	if err != nil {
		return nil, err
	}

	rows, outputLoc, err := b.executeQuery(ctx, querySQL)
	if err != nil {
		return nil, err
	}
	agg := newAggregate("athena", b.tableRef(), outputLoc, req)
	if len(rows) == 0 {
		return nil, errors.New("Athena did not return a result header")
	}
	for _, row := range rows[1:] {
		if len(row) != 5+len(compiled)*3 {
			return nil, fmt.Errorf("unexpected Athena aggregation column count %d", len(row))
		}
		n, err := strconv.Atoi(row[2])
		if err != nil {
			return nil, fmt.Errorf("invalid Athena event count: %w", err)
		}
		obs := Observation{Account: row[0], Region: row[1], Events: n, First: row[3], Last: row[4]}
		values := make([]int, len(row)-5)
		for i, v := range row[5:] {
			values[i], err = strconv.Atoi(v)
			if err != nil {
				return nil, fmt.Errorf("invalid Athena hit count: %w", err)
			}
		}
		agg.add(obs, compiled, values)
	}
	return agg.finish(req, querySQL, func(r InspectRequest) ([]HitEvent, error) { return b.Inspect(ctx, r) })
}

func (b *AthenaBackend) Inspect(ctx context.Context, req InspectRequest) ([]HitEvent, error) {
	if req.Kernel.Confidence == kernel.ConfidenceStatic {
		return nil, nil
	}
	sqlText, err := BuildInspectSQL(b.tableRef(), req)
	if err != nil {
		return nil, err
	}
	rows, _, err := b.executeQuery(ctx, sqlText)
	if err != nil {
		return nil, err
	}
	if len(rows) <= 1 {
		return nil, nil
	}
	var hits []HitEvent
	for _, r := range rows[1:] {
		get := func(idx int) string {
			if idx < len(r) {
				return r[idx]
			}
			return ""
		}
		hits = append(hits, HitEvent{
			EventID:          get(0),
			EventTime:        get(1),
			EventSource:      get(2),
			EventName:        get(3),
			AWSRegion:        get(4),
			AccountID:        get(5),
			PrincipalType:    get(6),
			PrincipalARN:     get(7),
			SessionIssuerARN: get(8),
			SourceIP:         get(9),
			UserAgent:        get(10),
			RequestParams:    get(11),
			Waived:           strings.EqualFold(get(12), "true"), Exempt: strings.EqualFold(get(13), "true"),
		})
	}
	return hits, nil
}

func (b *AthenaBackend) executeQuery(ctx context.Context, sqlText string) ([][]string, string, error) {
	input := &athena.StartQueryExecutionInput{
		QueryString: aws.String(sqlText),
		QueryExecutionContext: &athenatypes.QueryExecutionContext{
			Database: aws.String(b.cfg.Database),
		},
		ResultConfiguration: &athenatypes.ResultConfiguration{
			OutputLocation: aws.String(b.cfg.OutputS3URI),
		},
	}
	if b.cfg.WorkGroup != "" {
		input.WorkGroup = aws.String(b.cfg.WorkGroup)
	}

	started, err := b.cfg.Client.StartQueryExecution(ctx, input)
	if err != nil {
		return nil, "", fmt.Errorf("athena StartQueryExecution: %w", err)
	}
	qid := aws.ToString(started.QueryExecutionId)
	if qid == "" {
		return nil, "", errors.New("athena StartQueryExecution returned empty execution ID")
	}

	var outputLocation string
	for {
		execOut, err := b.cfg.Client.GetQueryExecution(ctx, &athena.GetQueryExecutionInput{
			QueryExecutionId: aws.String(qid),
		})
		if err != nil {
			return nil, "", fmt.Errorf("athena GetQueryExecution(%s): %w", qid, err)
		}
		if execOut.QueryExecution == nil || execOut.QueryExecution.Status == nil {
			return nil, "", fmt.Errorf("athena query %s returned nil status", qid)
		}
		if execOut.QueryExecution.ResultConfiguration != nil {
			outputLocation = aws.ToString(execOut.QueryExecution.ResultConfiguration.OutputLocation)
		}
		st := execOut.QueryExecution.Status.State
		switch st {
		case athenatypes.QueryExecutionStateSucceeded:
			goto fetchResults
		case athenatypes.QueryExecutionStateFailed, athenatypes.QueryExecutionStateCancelled:
			reason := aws.ToString(execOut.QueryExecution.Status.StateChangeReason)
			return nil, outputLocation, fmt.Errorf("athena query %s %s: %s", qid, st, reason)
		default:
			select {
			case <-ctx.Done():
				return nil, outputLocation, ctx.Err()
			case <-time.After(b.cfg.PollInterval):
			}
		}
	}

fetchResults:
	var allRows [][]string
	var nextToken *string
	for {
		resOut, err := b.cfg.Client.GetQueryResults(ctx, &athena.GetQueryResultsInput{
			QueryExecutionId: aws.String(qid),
			NextToken:        nextToken,
		})
		if err != nil {
			return nil, outputLocation, fmt.Errorf("athena GetQueryResults(%s): %w", qid, err)
		}
		if resOut.ResultSet != nil {
			for _, row := range resOut.ResultSet.Rows {
				vals := make([]string, len(row.Data))
				for idx, datum := range row.Data {
					vals[idx] = aws.ToString(datum.VarCharValue)
				}
				allRows = append(allRows, vals)
			}
		}
		if resOut.NextToken == nil || *resOut.NextToken == "" {
			break
		}
		nextToken = resOut.NextToken
	}
	if outputLocation == "" {
		outputLocation = b.cfg.OutputS3URI
	}
	return allRows, outputLocation, nil
}

// ValidateSchema type-checks the projections and JSON operators used by the
// simulator. This runs only for a user-selected table and result destination.
func (b *AthenaBackend) ValidateSchema(ctx context.Context) error {
	_, _, err := b.executeQuery(ctx, `SELECT eventID, eventTime, eventName, eventSource, awsRegion,
 recipientAccountId, errorCode, sourceIPAddress, userAgent, userIdentity.type,
 userIdentity.arn, userIdentity.accountId, userIdentity.sessionContext.sessionIssuer.arn,
 json_extract_scalar(requestParameters, '$.name'),
 json_extract_scalar(additionalEventData, '$.TLSVersion'),
 json_extract_scalar(tlsDetails, '$.tlsVersion')
 FROM `+b.tableRef()+` LIMIT 0`)
	return err
}
