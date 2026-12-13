package mcp

import (
	"encoding/json"
	"fmt"
	"slices"
)

// Native plugins are started in a host-dependent directory. The standalone
// interface retains its legacy --config contract for CI and other MCP clients.
func (s *Server) schemas() []fields {
	all := toolSchemas()
	if !s.Plugin {
		return all
	}
	var out []fields
	for _, tool := range all {
		name := tool["name"].(string)
		input := tool["inputSchema"].(fields)
		props := input["properties"].(fields)
		if readsWorkspaceEvents(name) || name == "popcorn_logs" {
			props["allow_athena"] = fields{"type": "boolean", "description": "Only for approved Athena query costs and writes to the selected output prefix."}
		}
		if readsWorkspaceEvents(name) || name == "popcorn_logs" || name == "popcorn_init" || name == "popcorn_discover" || name == "popcorn_verify" {
			props["allow_aws"] = fields{"type": "boolean", "description": "Only if the user approved this AWS read and scope."}
		}
		switch name {
		case "popcorn_compile":
			continue
		case "popcorn_init":
			for _, key := range []string{"config_path", "force", "install_skill"} {
				delete(props, key)
			}
		case "popcorn_draft_waiver":
			delete(props, "mark_reviewed")
			props["days"] = fields{"type": "integer", "minimum": 1, "maximum": 3650}
			req, _ := input["required"].([]string)
			input["required"] = append(req, "target", "days")
		}
		switch name {
		case "popcorn_init", "popcorn_configure", "popcorn_draft_waiver", "popcorn_logs", "popcorn_discover":
			props["approved"] = fields{"type": "boolean", "description": "Set true only for user-approved writes. Required for saving or applying settings, creating a workspace, recording decisions and writing exceptions."}
		}
		switch name {
		case "popcorn_init", "popcorn_configure", "popcorn_draft_waiver":
			req, _ := input["required"].([]string)
			input["required"] = append(req, "approved")
		}
		out = append(out, tool)
	}
	return out
}

// Some saved-workspace operations run a simulation as part of preflight.
// Apply the same read and cost confirmations as the initial assessment.
func readsWorkspaceEvents(name string) bool {
	switch name {
	case "popcorn_status", "popcorn_configure", "popcorn_dry_run", "popcorn_inspect_hits", "popcorn_prepare_change":
		return true
	}
	return false
}

func (s *Server) pluginGuard(name string, raw json.RawMessage) error {
	switch name {
	case "popcorn_compile":
		return fmt.Errorf("use popcorn_prepare_change and your editor for a reviewed proposal")
	case "popcorn_init", "popcorn_draft_waiver", "popcorn_logs", "popcorn_discover", "popcorn_verify":
	default:
		if !readsWorkspaceEvents(name) {
			return nil
		}
	}
	var a struct {
		Demo                         bool
		Backend                      string
		AllowAWS                     bool `json:"allow_aws"`
		AllowAthena                  bool `json:"allow_athena"`
		Approved, Save, Apply, Force bool
		Path                         string `json:"config_path"`
		Install                      bool   `json:"install_skill"`
		Days                         int
		Target                       string
		Mark                         bool     `json:"mark_reviewed"`
		Safety                       bool     `json:"safety_confirmed"`
		Roles                        []string `json:"break_glass_principals"`
		Resolve                      string   `json:"resolve_action"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return err
	}
	aws := name == "popcorn_discover" || name == "popcorn_init" && !a.Demo || name == "popcorn_logs" && a.Backend == "athena"
	athena := name == "popcorn_logs" && a.Backend == "athena" && a.Save
	if readsWorkspaceEvents(name) || name == "popcorn_verify" {
		cfg, err := s.workspaceConfig()
		if err != nil {
			return err
		}
		if name == "popcorn_verify" {
			aws = cfg.Mode != "demo"
		} else {
			aws, athena = cloudLogs(cfg), cfg.Logs.Backend == "athena"
			if cfg.Mode == "demo" && aws {
				return fmt.Errorf("a synthetic workspace cannot query AWS")
			}
		}
	}
	if aws && !a.AllowAWS {
		return fmt.Errorf("confirm the AWS scope before setting allow_aws")
	}
	if athena && !a.AllowAthena {
		return fmt.Errorf("confirm Athena costs and output prefix before setting allow_athena")
	}
	if (readsWorkspaceEvents(name) && name != "popcorn_configure") || name == "popcorn_verify" {
		return nil
	}
	if name == "popcorn_discover" && !a.Apply || name == "popcorn_logs" && !a.Save {
		return nil
	}
	if s.Repo == "" || !a.Approved {
		return fmt.Errorf("select the checkout and obtain explicit approval for this write first")
	}
	if a.Path != "" || a.Force || a.Install || a.Mark {
		return fmt.Errorf("plugins cannot override workspace paths, replace workspaces, install extra skills or silently mark exceptions reviewed")
	}
	if name == "popcorn_init" {
		return nil
	}
	cfg, err := s.workspaceConfig()
	if err != nil {
		return err
	}
	if name == "popcorn_configure" {
		if a.Safety && cfg.Mode != "demo" && len(a.Roles) == 0 {
			return fmt.Errorf("supply the confirmed recovery role ARNs when confirming safety")
		}
		if a.Resolve != "" && !slices.Contains([]string{"defer", "accept"}, a.Resolve) {
			return fmt.Errorf("choose accept or defer")
		}
	}
	if name == "popcorn_draft_waiver" {
		if a.Days < 1 || a.Days > 3650 || a.Target != cfg.ActiveTarget {
			return fmt.Errorf("confirm the active target, actual owner, tracking ticket and duration (1–3650 days)")
		}
	}
	return nil
}
