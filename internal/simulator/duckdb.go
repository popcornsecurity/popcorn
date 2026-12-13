package simulator

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/popcornsecurity/popcorn/internal/kernel"
)

// DuckDBBackend executes single-pass CloudTrail SQL simulations against local files (JSON, JSONL, gzip, Parquet)
// or direct S3 URIs via DuckDB httpfs.
type DuckDBBackend struct {
	EventsPath string
	AWSRegion  string
	AWSProfile string
}

func NewDuckDBBackend(eventsPath, awsRegion, awsProfile string) *DuckDBBackend {
	return &DuckDBBackend{
		EventsPath: eventsPath,
		AWSRegion:  awsRegion,
		AWSProfile: awsProfile,
	}
}

func (b *DuckDBBackend) Name() string {
	return "duckdb"
}

func (b *DuckDBBackend) Simulate(ctx context.Context, req SimulateRequest) (*SimulationReport, error) {
	_, end, err := window(req.WindowDays, req.End)
	if err != nil {
		return nil, err
	}
	req.End = end
	db, err := b.openLoadedDB(ctx, req.Accounts)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	querySQL, compiled, err := BuildSinglePassSQL("cloudtrail_events", req)
	if err != nil {
		return nil, err
	}

	agg := newAggregate("duckdb", b.EventsPath, "", req)
	rows, err := db.QueryContext(ctx, querySQL)
	if err != nil {
		return nil, fmt.Errorf("duckdb single-pass simulation failed: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var obs Observation
		dest := []any{&obs.Account, &obs.Region, &obs.Events, &obs.First, &obs.Last}
		values := make([]int, len(compiled)*3)
		for i := range values {
			dest = append(dest, &values[i])
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		agg.add(obs, compiled, values)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return agg.finish(req, querySQL, func(r InspectRequest) ([]HitEvent, error) { return b.inspectWithDB(ctx, db, r) })
}

func (b *DuckDBBackend) Inspect(ctx context.Context, req InspectRequest) ([]HitEvent, error) {
	_, end, err := window(req.WindowDays, req.End)
	if err != nil {
		return nil, err
	}
	req.End = end
	db, err := b.openLoadedDB(ctx, req.Accounts)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return b.inspectWithDB(ctx, db, req)
}

func (b *DuckDBBackend) inspectWithDB(ctx context.Context, db *sql.DB, req InspectRequest) ([]HitEvent, error) {
	if req.Kernel.Confidence == kernel.ConfidenceStatic {
		return nil, nil
	}
	sqlText, err := BuildInspectSQL("cloudtrail_events", req)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, sqlText)
	if err != nil {
		return nil, fmt.Errorf("duckdb inspect %s: %w", req.Kernel.ID, err)
	}
	defer rows.Close()

	var hits []HitEvent
	for rows.Next() {
		var h HitEvent
		if err := rows.Scan(
			&h.EventID,
			&h.EventTime,
			&h.EventSource,
			&h.EventName,
			&h.AWSRegion,
			&h.AccountID,
			&h.PrincipalType,
			&h.PrincipalARN,
			&h.SessionIssuerARN,
			&h.SourceIP,
			&h.UserAgent,
			&h.RequestParams,
			&h.Waived, &h.Exempt,
		); err != nil {
			return nil, err
		}
		hits = append(hits, h)
	}
	return hits, rows.Err()
}

func (b *DuckDBBackend) openLoadedDB(ctx context.Context, accounts []string) (*sql.DB, error) {
	if strings.TrimSpace(b.EventsPath) == "" {
		return nil, fmt.Errorf("duckdb events_path is empty")
	}
	db, err := kernel.OpenInMemoryDuckDB()
	if err != nil {
		return nil, err
	}

	if strings.HasPrefix(b.EventsPath, "s3://") {
		if err := b.loadFromS3(ctx, db, accounts); err != nil {
			_ = db.Close()
			return nil, err
		}
		return db, nil
	}

	if strings.HasSuffix(strings.ToLower(b.EventsPath), ".parquet") {
		escaped := strings.ReplaceAll(b.EventsPath, "'", "''")
		if _, err := db.ExecContext(ctx, fmt.Sprintf("CREATE OR REPLACE TABLE cloudtrail_events AS SELECT * FROM read_parquet('%s')", escaped)); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("duckdb read_parquet(%s): %w", b.EventsPath, err)
		}
		return db, nil
	}

	events, err := loadLocalCloudTrailFiles(b.EventsPath)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := kernel.InsertCloudTrailEvents(db, "cloudtrail_events", events); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// loadFromS3 loads CloudTrail with temporary credentials from the local SDK profile.
func (b *DuckDBBackend) loadFromS3(ctx context.Context, db *sql.DB, accounts []string) error {
	setupStmts := []string{
		"INSTALL httpfs; LOAD httpfs;",
	}
	for _, s := range setupStmts {
		if _, err := db.ExecContext(ctx, s); err != nil {
			return fmt.Errorf("duckdb S3 extension setup failed (%s): %w", s, err)
		}
	}
	// Resolve the same SDK profile as Organizations, including IAM Identity Center.
	// DuckDB's legacy load_aws_credentials does not reliably support SSO.
	var opts []func(*awsconfig.LoadOptions) error
	if b.AWSProfile != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(b.AWSProfile))
	}
	if b.AWSRegion != "" {
		opts = append(opts, awsconfig.WithRegion(b.AWSRegion))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return err
	}
	creds, err := cfg.Credentials.Retrieve(ctx)
	if err != nil {
		return fmt.Errorf("resolve AWS session for CloudTrail: %w", err)
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	// This secret dies with this in-memory database. Never include its SQL in errors.
	statement := "CREATE TEMPORARY SECRET popcorn_logs (TYPE s3, KEY_ID " + quote(creds.AccessKeyID) + ", SECRET " + quote(creds.SecretAccessKey)
	if creds.SessionToken != "" {
		statement += ", SESSION_TOKEN " + quote(creds.SessionToken)
	}
	if cfg.Region != "" {
		statement += ", REGION " + quote(cfg.Region)
	}
	if _, err := db.ExecContext(ctx, statement+")"); err != nil {
		return fmt.Errorf("could not initialize a temporary DuckDB S3 session")
	}
	paths := []string{b.EventsPath}
	if strings.Contains(b.EventsPath, "/{account}/") {
		paths = nil
		for _, id := range accounts {
			if len(id) != 12 || strings.Trim(id, "0123456789") != "" {
				return fmt.Errorf("invalid CloudTrail target account %q", id)
			}
			paths = append(paths, strings.ReplaceAll(b.EventsPath, "{account}", id))
		}
		if len(paths) == 0 {
			return fmt.Errorf("choose an OU with member accounts before scanning")
		}
	}
	for i, path := range paths {
		paths[i] = "'" + strings.ReplaceAll(path, "'", "''") + "'"
	}
	uri := "[" + strings.Join(paths, ",") + "]"
	// Support both S3 Parquet exports and standard CloudTrail S3 Records JSON.gz files
	if strings.Contains(strings.ToLower(b.EventsPath), ".parquet") {
		_, err := db.ExecContext(ctx, fmt.Sprintf("CREATE OR REPLACE TABLE cloudtrail_events AS SELECT * FROM read_parquet(%s)", uri))
		if err != nil {
			return fmt.Errorf("duckdb S3 read_parquet(%s): %w", b.EventsPath, err)
		}
		return nil
	}

	populateSQL := fmt.Sprintf(`
		INSERT INTO cloudtrail_events (
			eventVersion, eventID, eventTime, eventSource, eventName, awsRegion,
			sourceIPAddress, userAgent, errorCode, errorMessage, recipientAccountId,
			eventType, readOnly, managementEvent, userIdentity,
			requestParameters, responseElements, additionalEventData, serviceEventDetails, resources, tlsDetails
		)
		SELECT
			json_extract_string(rec, '$.eventVersion'),
			json_extract_string(rec, '$.eventID'),
			json_extract_string(rec, '$.eventTime'),
			json_extract_string(rec, '$.eventSource'),
			json_extract_string(rec, '$.eventName'),
			json_extract_string(rec, '$.awsRegion'),
			json_extract_string(rec, '$.sourceIPAddress'),
			json_extract_string(rec, '$.userAgent'),
			json_extract_string(rec, '$.errorCode'),
			json_extract_string(rec, '$.errorMessage'),
			json_extract_string(rec, '$.recipientAccountId'),
			json_extract_string(rec, '$.eventType'),
			COALESCE(TRY_CAST(json_extract_string(rec, '$.readOnly') AS BOOLEAN), FALSE),
			COALESCE(TRY_CAST(json_extract_string(rec, '$.managementEvent') AS BOOLEAN), TRUE),
			json_transform(COALESCE(json_extract(rec, '$.userIdentity'), '{}'::JSON), '{"type":"VARCHAR","principalId":"VARCHAR","arn":"VARCHAR","accountId":"VARCHAR","invokedBy":"VARCHAR","accessKeyId":"VARCHAR","userName":"VARCHAR","sessionContext":{"attributes":{"mfaAuthenticated":"VARCHAR","creationDate":"VARCHAR"},"sessionIssuer":{"type":"VARCHAR","principalId":"VARCHAR","arn":"VARCHAR","accountId":"VARCHAR","userName":"VARCHAR"}}}'),
			CAST(json_extract(rec, '$.requestParameters') AS VARCHAR),
			CAST(json_extract(rec, '$.responseElements') AS VARCHAR),
			CAST(json_extract(rec, '$.additionalEventData') AS VARCHAR),
			CAST(json_extract(rec, '$.serviceEventDetails') AS VARCHAR),
			CAST(json_extract(rec, '$.resources') AS VARCHAR),
			CAST(json_extract(rec, '$.tlsDetails') AS VARCHAR)
		FROM (
			SELECT unnest(CAST(json_extract(raw_json, '$.Records') AS JSON[])) AS rec
			FROM read_json_objects(%s) AS t(raw_json)
		)
	`, uri)
	if _, err := db.ExecContext(ctx, populateSQL); err != nil {
		return fmt.Errorf("duckdb S3 CloudTrail scan (%s): %w", b.EventsPath, err)
	}
	return nil
}

func loadLocalCloudTrailFiles(targetPath string) ([]map[string]any, error) {
	info, err := os.Stat(targetPath)
	if err != nil {
		return nil, fmt.Errorf("stat events_path %q: %w", targetPath, err)
	}
	var files []string
	if info.IsDir() {
		err := filepath.WalkDir(targetPath, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !d.Type().IsRegular() {
				return nil
			}
			lower := strings.ToLower(d.Name())
			if strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".jsonl") || strings.HasSuffix(lower, ".json.gz") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		sort.Strings(files)
	} else {
		files = []string{targetPath}
	}

	var allEvents []map[string]any
	for _, f := range files {
		evts, err := parseCloudTrailFile(f)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", f, err)
		}
		allEvents = append(allEvents, evts...)
	}
	return allEvents, nil
}

func parseCloudTrailFile(filePath string) ([]map[string]any, error) {
	rawBytes, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(strings.ToLower(filePath), ".gz") {
		gz, err := gzip.NewReader(bytes.NewReader(rawBytes))
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		rawBytes, err = io.ReadAll(gz)
		if err != nil {
			return nil, err
		}
	}
	trimmed := bytes.TrimSpace(rawBytes)
	if len(trimmed) == 0 {
		return nil, nil
	}

	// Format 1: JSON array of CloudTrail events
	if trimmed[0] == '[' {
		var arr []map[string]any
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, err
		}
		return arr, nil
	}

	// Format 2: Standard CloudTrail {"Records": [...]} envelope (or single event JSON)
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err == nil {
		if recs, ok := obj["Records"].([]any); ok {
			out := make([]map[string]any, 0, len(recs))
			for _, r := range recs {
				if m, isMap := r.(map[string]any); isMap {
					out = append(out, m)
				}
			}
			return out, nil
		}
		return []map[string]any{obj}, nil
	}

	// Format 3: Newline-delimited JSONL
	var out []map[string]any
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var item map[string]any
		if err := json.Unmarshal(line, &item); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, scanner.Err()
}
