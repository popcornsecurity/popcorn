package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/popcornsecurity/popcorn/internal/app"
	"github.com/popcornsecurity/popcorn/internal/config"
	awsorg "github.com/popcornsecurity/popcorn/internal/org/aws"
	"github.com/popcornsecurity/popcorn/internal/simulator"
)

func logsSchema() fields {
	return schema("popcorn_logs", "Discover compatible Athena tables and workgroup output, or select DuckDB over CloudTrail S3. Listing uses metadata only. Set save after confirming the source and results destination. Saving Athena runs a schema check (LIMIT 0) with that output prefix.", fields{
		"backend":       fields{"type": "string", "enum": []string{"duckdb", "athena"}},
		"database":      stringField("Optional Athena database filter"),
		"table":         stringField("Optional Athena table filter"),
		"workgroup":     stringField("Default primary"),
		"output_s3_uri": stringField("Approved Athena query results prefix if the workgroup has no output"),
		"events_path":   stringField("S3 CloudTrail JSON glob with {account} or a local export"),
		"save":          fields{"type": "boolean"},
	}, "backend")
}

func logsTool(ctx context.Context, svc *app.App, raw json.RawMessage) (any, error) {
	var args struct {
		config.AthenaConfig
		Backend    string `json:"backend"`
		EventsPath string `json:"events_path"`
		Save       bool   `json:"save"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, err
	}
	logs := svc.Config.Logs
	if svc.Config.Mode == "demo" {
		return nil, fmt.Errorf("open a live AWS workspace before changing log sources")
	}
	switch args.Backend {
	case "duckdb":
		if args.EventsPath != "" {
			logs.EventsPath = args.EventsPath
		}
		if logs.EventsPath == "" {
			return nil, fmt.Errorf("no S3 log path found. Check the trail home region or supply an existing export")
		}
	case "athena":
		if !args.Save {
			list, err := awsorg.AthenaCandidates(ctx, logs, args.AthenaConfig)
			if err != nil {
				return nil, fmt.Errorf("Athena listing failed. Choose DuckDB or supply a confirmed database, table, workgroup and output_s3_uri to save directly: %w", err)
			}
			return fields{"saved": false, "candidates": list, "next": "Confirm the CloudTrail source and query destination before saving. Use DuckDB or popcorn_prepare_athena if none match."}, nil
		}
		if args.WorkGroup == "" {
			args.WorkGroup = "primary"
		}
		if !strings.HasPrefix(args.OutputS3URI, "s3://") || args.Database == "" || args.Table == "" {
			return nil, fmt.Errorf("provide the confirmed database, table and output_s3_uri")
		}
		client, err := simulator.NewAthenaBackend(ctx, simulator.AthenaBackendConfig{Database: args.Database, Table: args.Table, WorkGroup: args.WorkGroup, OutputS3URI: args.OutputS3URI, AWSRegion: logs.AWSRegion, AWSProfile: logs.AWSProfile})
		if err != nil {
			return nil, err
		}
		if err := client.ValidateSchema(ctx); err != nil {
			return nil, fmt.Errorf("Athena schema check failed. Verify JSON string columns including tlsDetails, or keep DuckDB: %w", err)
		}
		logs.Athena = args.AthenaConfig
	default:
		return nil, fmt.Errorf("choose duckdb or athena")
	}
	logs.Backend = args.Backend
	if args.Save {
		if logs != svc.Config.Logs {
			logs.CoverageFile = ""
			for i := range svc.Config.Targets {
				svc.Config.Targets[i].Reviews = nil
			}
		}
		svc.Config.Logs = logs
		if err := svc.Config.Save(""); err != nil {
			return nil, err
		}
	}
	return fields{"saved": args.Save, "logs": logs}, nil
}
