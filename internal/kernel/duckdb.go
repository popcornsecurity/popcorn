package kernel

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	_ "github.com/duckdb/duckdb-go/v2"
)

// CloudTrailTableDDL creates an Athena-compatible cloudtrail_events table in DuckDB,
// including STRUCT userIdentity and VARCHAR JSON request/response payloads.
const CloudTrailTableDDL = `
CREATE OR REPLACE MACRO json_extract_scalar(j, p) AS json_extract_string(j, p);
CREATE OR REPLACE MACRO regexp_like(s, p) AS COALESCE(regexp_matches(CAST(s AS VARCHAR), p), FALSE);

CREATE TABLE IF NOT EXISTS cloudtrail_events (
	eventVersion VARCHAR,
	eventID VARCHAR,
	eventTime VARCHAR,
	eventSource VARCHAR,
	eventName VARCHAR,
	awsRegion VARCHAR,
	sourceIPAddress VARCHAR,
	userAgent VARCHAR,
	errorCode VARCHAR,
	errorMessage VARCHAR,
	recipientAccountId VARCHAR,
	eventType VARCHAR,
	readOnly BOOLEAN,
	managementEvent BOOLEAN,
	userIdentity STRUCT(
		type VARCHAR,
		principalId VARCHAR,
		arn VARCHAR,
		accountId VARCHAR,
		invokedBy VARCHAR,
		accessKeyId VARCHAR,
		userName VARCHAR,
		sessionContext STRUCT(
			attributes STRUCT(
				mfaAuthenticated VARCHAR,
				creationDate VARCHAR
			),
			sessionIssuer STRUCT(
				type VARCHAR,
				principalId VARCHAR,
				arn VARCHAR,
				accountId VARCHAR,
				userName VARCHAR
			)
		)
	),
	requestParameters VARCHAR,
	responseElements VARCHAR,
	additionalEventData VARCHAR,
	serviceEventDetails VARCHAR,
	resources VARCHAR,
	tlsDetails VARCHAR
);
`

// OpenInMemoryDuckDB opens a fresh in-memory DuckDB instance initialized with the Athena-compatible CloudTrail schema.
func OpenInMemoryDuckDB() (*sql.DB, error) {
	db, err := sql.Open("duckdb", "")
	if err != nil {
		return nil, fmt.Errorf("open duckdb: %w", err)
	}
	if _, err := db.Exec(CloudTrailTableDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init duckdb schema: %w", err)
	}
	return db, nil
}

// InsertCloudTrailEvents normalizes raw CloudTrail event maps (from CloudTrail Records JSON, JSONL, or YAML fixtures)
// and inserts them into the DuckDB table named tableName (default "cloudtrail_events").
func InsertCloudTrailEvents(db *sql.DB, tableName string, events []map[string]any) error {
	if tableName == "" {
		tableName = "cloudtrail_events"
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	query := fmt.Sprintf(`
		INSERT INTO %s (
			eventVersion, eventID, eventTime, eventSource, eventName, awsRegion,
			sourceIPAddress, userAgent, errorCode, errorMessage, recipientAccountId,
			eventType, readOnly, managementEvent,
			userIdentity,
			requestParameters, responseElements, additionalEventData, serviceEventDetails, resources, tlsDetails
		) VALUES (
			?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?,
			?, ?, ?,
			json_transform(?, '{"type":"VARCHAR","principalId":"VARCHAR","arn":"VARCHAR","accountId":"VARCHAR","invokedBy":"VARCHAR","accessKeyId":"VARCHAR","userName":"VARCHAR","sessionContext":{"attributes":{"mfaAuthenticated":"VARCHAR","creationDate":"VARCHAR"},"sessionIssuer":{"type":"VARCHAR","principalId":"VARCHAR","arn":"VARCHAR","accountId":"VARCHAR","userName":"VARCHAR"}}}'),
			?, ?, ?, ?, ?, ?
		)
	`, tableName)

	stmt, err := tx.Prepare(query)
	if err != nil {
		return fmt.Errorf("prepare cloudtrail insert: %w", err)
	}
	defer stmt.Close()

	for i, ev := range events {
		eventID := optStr(ev, "eventID")
		if !eventID.Valid || eventID.String == "" {
			eventID = sql.NullString{String: fmt.Sprintf("evt-%05d", i+1), Valid: true}
		}
		eventVersion := optStr(ev, "eventVersion")
		if !eventVersion.Valid {
			eventVersion = sql.NullString{String: "1.09", Valid: true}
		}
		eventType := optStr(ev, "eventType")
		if !eventType.Valid {
			eventType = sql.NullString{String: "AwsApiCall", Valid: true}
		}
		readOnly := optBool(ev, "readOnly", false)
		mgmt := optBool(ev, "managementEvent", true)

		uidJSON, err := toJSONStringOrObject(ev["userIdentity"], "{}")
		if err != nil {
			return fmt.Errorf("event %d userIdentity: %w", i, err)
		}
		reqParams, err := toNullableJSONString(ev["requestParameters"])
		if err != nil {
			return fmt.Errorf("event %d requestParameters: %w", i, err)
		}
		respElems, err := toNullableJSONString(ev["responseElements"])
		if err != nil {
			return fmt.Errorf("event %d responseElements: %w", i, err)
		}
		addData, err := toNullableJSONString(ev["additionalEventData"])
		if err != nil {
			return fmt.Errorf("event %d additionalEventData: %w", i, err)
		}
		svcDetails, err := toNullableJSONString(ev["serviceEventDetails"])
		if err != nil {
			return fmt.Errorf("event %d serviceEventDetails: %w", i, err)
		}
		resources, err := toNullableJSONString(ev["resources"])
		if err != nil {
			return fmt.Errorf("event %d resources: %w", i, err)
		}
		tlsDetails, err := toNullableJSONString(ev["tlsDetails"])
		if err != nil {
			return fmt.Errorf("event %d tlsDetails: %w", i, err)
		}

		_, err = stmt.Exec(
			eventVersion,
			eventID,
			optStr(ev, "eventTime"),
			optStr(ev, "eventSource"),
			optStr(ev, "eventName"),
			optStr(ev, "awsRegion"),
			optStr(ev, "sourceIPAddress"),
			optStr(ev, "userAgent"),
			optStr(ev, "errorCode"),
			optStr(ev, "errorMessage"),
			optStr(ev, "recipientAccountId"),
			eventType,
			readOnly,
			mgmt,
			uidJSON,
			reqParams,
			respElems,
			addData,
			svcDetails,
			resources,
			tlsDetails,
		)
		if err != nil {
			return fmt.Errorf("insert cloudtrail event %d (%v): %w", i, eventID.String, err)
		}
	}

	return tx.Commit()
}

func optStr(m map[string]any, key string) sql.NullString {
	v, ok := m[key]
	if !ok || v == nil {
		return sql.NullString{}
	}
	s := strings.TrimSpace(fmt.Sprintf("%v", v))
	if s == "" || s == "<nil>" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func optBool(m map[string]any, key string, def bool) bool {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return strings.EqualFold(b, "true")
	default:
		return def
	}
}

func toJSONStringOrObject(v any, fallback string) (string, error) {
	if v == nil {
		return fallback, nil
	}
	if s, ok := v.(string); ok {
		if strings.TrimSpace(s) == "" {
			return fallback, nil
		}
		return s, nil
	}
	b, err := json.Marshal(normalizeYAMLMap(v))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func toNullableJSONString(v any) (sql.NullString, error) {
	if v == nil {
		return sql.NullString{}, nil
	}
	if s, ok := v.(string); ok {
		if strings.TrimSpace(s) == "" {
			return sql.NullString{}, nil
		}
		return sql.NullString{String: s, Valid: true}, nil
	}
	b, err := json.Marshal(normalizeYAMLMap(v))
	if err != nil {
		return sql.NullString{}, err
	}
	return sql.NullString{String: string(b), Valid: true}, nil
}

func normalizeYAMLMap(v any) any {
	switch node := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(node))
		for k, val := range node {
			out[k] = normalizeYAMLMap(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(node))
		for k, val := range node {
			out[fmt.Sprintf("%v", k)] = normalizeYAMLMap(val)
		}
		return out
	case []any:
		out := make([]any, len(node))
		for i, elem := range node {
			out[i] = normalizeYAMLMap(elem)
		}
		return out
	default:
		return v
	}
}
