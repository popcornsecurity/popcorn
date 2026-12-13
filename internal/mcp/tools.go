package mcp

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/popcornsecurity/popcorn/internal/app"
)

type fields = map[string]any

func schema(name, description string, props fields, required ...string) fields {
	input := fields{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		input["required"] = required
	}
	return fields{"name": name, "description": description, "inputSchema": input}
}
func stringField(desc string) fields { return fields{"type": "string", "description": desc} }
func repoSchemas() []fields {
	opts := fields{"terraform_root": stringField("Existing Terraform root relative to the selected checkout. Use . for its top level."), "provider_alias": stringField("Existing AWS Organizations provider alias without aws. Leave out to use its default provider."), "with_alerting": fields{"type": "boolean"}}
	return []fields{
		schema("popcorn_open_repo", "Select a checkout for tracing or preparing a change. Find Terraform directories and resume its popcorn.yaml. No writes.", fields{"path": stringField("Absolute path to the checkout the user provided.")}, "path"),
		schema("popcorn_prepare_change", "Return exact Terraform module files and root module call for the coding agent to add with its editor. Requires safety confirmation and review of active conflicts. Never applies or writes Terraform.", opts, "terraform_root"),
		schema("popcorn_check_change", "Compare the agent's edits to the generated module and wiring. File equality does not imply deployment.", opts, "terraform_root"),
		schema("popcorn_verify", "Read AWS Organizations direct attachments and compare policy content for the target. Report missing, drift or unknown permissions.", fields{"target": stringField("Target slug, defaults to active target")}),
	}
}

func scanOptions(svc *app.App, raw json.RawMessage) error {
	var a struct {
		Days *int    `json:"days"`
		AsOf *string `json:"as_of"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return err
	}
	return setWindow(svc, a.Days, a.AsOf)
}

func setWindow(svc *app.App, days *int, asOf *string) error {
	if days != nil {
		if *days < 1 || *days > 3650 {
			return fmt.Errorf("days must be 1 to 3650")
		}
		svc.Config.Logs.WindowDays = *days
	}
	if asOf != nil {
		if *asOf == "now" {
			svc.Config.Logs.AsOf = time.Time{}
			return nil
		}
		end, err := time.Parse(time.RFC3339, *asOf)
		if err != nil {
			return fmt.Errorf("use an RFC3339 timestamp or now for as_of")
		}
		if end.After(svc.Now()) {
			return fmt.Errorf("as_of cannot be in the future")
		}
		svc.Config.Logs.AsOf = end.UTC()
	}
	return nil
}
