package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/popcornsecurity/popcorn/internal/config"
)

func scheduleSchema() fields {
	return schema("popcorn_schedule", "Only on request. Preview an optional user-level reassessment schedule for this workspace. Returns files for explicit review and installation by the host. Does not install, query AWS or apply changes.", fields{
		"cadence": fields{"type": "string", "enum": []string{"daily", "weekly"}},
	}, "cadence")
}

// Pin the approval to the workspace, target inventory, query source, parameters
// and rolling window. New settings require a new preview. No shell in the job.
func scheduleScope(c *config.Config) (string, error) {
	if c.Kernels.Source != "embedded" || c.Mode != "aws" || !c.Logs.AsOf.IsZero() {
		return "", fmt.Errorf("use a live workspace with embedded rules and a rolling window for scheduled checks")
	}
	t, err := c.Target("")
	if err != nil {
		return "", err
	}
	if len(t.Accounts) == 0 {
		return "", fmt.Errorf("select a populated target first")
	}
	if c.Logs.Backend != "athena" && c.Logs.EventsPath == "" {
		return "", fmt.Errorf("choose a log source first")
	}
	key := digest([]any{"reassess-v1", c.ConfigPath, c.Mode, c.OrgID, c.ManagementAccount, t.ID, t.AWSTargetID, t.Accounts, c.Logs, c.WaiversDir, c.EffectiveParameters(t.ID)})
	if key == "" {
		return "", fmt.Errorf("could not bind schedule to configuration")
	}
	return key, nil
}

func (s *Server) schedule(raw json.RawMessage) (any, error) {
	var a struct{ Cadence string }
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Cadence != "daily" && a.Cadence != "weekly" {
		return nil, fmt.Errorf("choose daily or weekly")
	}
	c, err := s.workspaceConfig()
	if err != nil {
		return nil, err
	}
	key, err := scheduleScope(c)
	if err != nil {
		return nil, err
	}
	bin, err := os.Executable()
	if err != nil {
		return nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	target, err := c.Target("")
	if err != nil {
		return nil, err
	}
	name := "org.popcorn.assess." + digest(c.ConfigPath)[:12]
	args := []string{bin, "reassess", "--config", c.ConfigPath, "--scope", key}
	files := fields{}
	var activate, disable []string
	switch runtime.GOOS {
	case "darwin":
		var b bytes.Buffer
		fmt.Fprintf(&b, `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array>`, name)
		for _, arg := range args {
			b.WriteString("<string>")
			if err := xml.EscapeText(&b, []byte(arg)); err != nil {
				return nil, err
			}
			b.WriteString("</string>")
		}
		b.WriteString("</array><key>StartCalendarInterval</key><dict><key>Hour</key><integer>9</integer><key>Minute</key><integer>0</integer>")
		if a.Cadence == "weekly" {
			b.WriteString("<key>Weekday</key><integer>1</integer>")
		}
		b.WriteString("</dict></dict></plist>")
		dest := filepath.Join(home, "Library/LaunchAgents", name+".plist")
		files[dest] = b.String()
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		activate = []string{"launchctl", "bootstrap", domain, dest}
		disable = []string{"launchctl", "bootout", domain + "/" + name}
	case "linux":
		spec := "*-*-* 09:00:00"
		if a.Cadence == "weekly" {
			spec = "Mon " + spec
		}
		path := filepath.Join(home, ".config/systemd/user", name)
		var quoted []string
		for _, arg := range args {
			if strings.ContainsAny(arg, "\n\r\x00") {
				return nil, fmt.Errorf("unsupported path in schedule")
			}
			quoted = append(quoted, fmt.Sprintf("%q", strings.NewReplacer("%", "%%", "$", "$$").Replace(arg)))
		}
		files[path+".service"] = "[Unit]\nDescription=Popcorn guardrail assessment\n[Service]\nType=oneshot\nExecStart=" + strings.Join(quoted, " ") + "\n"
		files[path+".timer"] = "[Unit]\nDescription=Popcorn guardrail schedule\n[Timer]\nOnCalendar=" + spec + "\nPersistent=true\n[Install]\nWantedBy=timers.target\n"
		activate = []string{"systemctl", "--user", "enable", "--now", name + ".timer"}
		disable = []string{"systemctl", "--user", "disable", "--now", name + ".timer"}
	default:
		return nil, fmt.Errorf("native schedules are available on macOS and Linux")
	}
	return fields{"status": "PREVIEW_ONLY", "cadence": a.Cadence, "local_time": "09:00 (Monday for weekly)", "target": c.ActiveTarget, "target_id": target.AWSTargetID, "member_accounts": len(target.Accounts), "log_source": c.Logs.EventsPath, "window_end": "One hour before each run. Full coverage still needs independent delivery evidence.", "profile": c.Logs.AWSProfile, "days": c.Logs.WindowDays, "backend": c.Logs.Backend, "athena_output": c.Logs.Athena.OutputS3URI, "files": files, "activate_argv": activate, "disable_argv": disable, "next": "Requires explicit approval to install these files and enable the user job. Explain repeated AWS reads, any Athena charges and result writes, local history, and the need for a valid session. No deployment or automatic messages. Check results with popcorn_changes_since. To cancel, disable the job and remove only these generated files. Refresh the schedule after changing scope or moving the binary."}, nil
}

// Reassess is the non-interactive entry point used only by approved schedules.
func Reassess(ctx context.Context, path, key string) error {
	if !filepath.IsAbs(path) || filepath.Base(path) != "popcorn.yaml" {
		return fmt.Errorf("use the absolute workspace path from the schedule preview")
	}
	s := &Server{Repo: filepath.Dir(path), ConfigPath: path}
	c, err := s.workspaceConfig()
	if err != nil {
		return err
	}
	expected, err := scheduleScope(c)
	if err != nil {
		return err
	}
	if key != expected {
		return fmt.Errorf("assessment scope changed. Review a new schedule")
	}
	a := scanArgs{Source: "workspace", Target: c.ActiveTarget, AllowAWS: true, AllowAthena: c.Logs.Backend == "athena", Remember: true}
	// Recheck the exact config used by the scan, including any concurrent edits.
	a.scheduleKey = key
	// Avoid the inevitable delivery gap of a window ending at this instant.
	end := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	a.AsOf = &end
	out, err := s.assess(ctx, a)
	if err != nil {
		return err
	}
	if out.(fields)["history_saved"] != true {
		return fmt.Errorf("assessment history not recorded")
	}
	return nil
}
