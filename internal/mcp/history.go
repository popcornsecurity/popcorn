package mcp

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/popcornsecurity/popcorn/internal/config"
	"github.com/popcornsecurity/popcorn/internal/simulator"
)

// Disk history contains counts and timestamps only. Even the scope (which
// includes account inventory and source) is represented by a one-way digest.
type observation struct {
	Verdict simulator.Verdict `json:"verdict"`
	Matches int               `json:"matches"`
	Waived  int               `json:"waived"`
	Exempt  int               `json:"exempt"`
}

type snapshot struct {
	Saved     time.Time              `json:"saved_at"`
	End       time.Time              `json:"window_end_exclusive"`
	Days      int                    `json:"days"`
	Verified  bool                   `json:"coverage_verified"`
	Synthetic bool                   `json:"synthetic"`
	Rules     map[string]observation `json:"rules"`
}

func (a *assessment) snapshot() snapshot {
	c := a.report.Coverage
	r := snapshot{Saved: time.Now().UTC(), End: c.WindowEnd, Days: c.WindowDays, Verified: c.Verified, Synthetic: c.Synthetic, Rules: map[string]observation{}}
	for _, v := range a.report.Results {
		r.Rules[v.KernelID] = observation{v.Verdict, v.UnwaivedHits, v.WaivedHits, v.ExemptHits}
	}
	return r
}

func digest(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func historyKey(c *config.Config, t *config.TargetConfig, params map[string]any) string {
	accounts := slices.Clone(t.Accounts)
	slices.Sort(accounts)
	location := c.ResolvePath(c.Logs.EventsPath)
	if c.Mode == "demo" {
		location = "synthetic"
	}
	if c.Logs.Backend == "athena" {
		location = c.Logs.Athena.Database + "." + c.Logs.Athena.Table
	}
	return digest([]any{"v1", c.Mode, c.OrgID, c.ManagementAccount, t.AWSTargetID, accounts, c.Logs.AWSProfile, c.Logs.AWSRegion, c.Logs.Backend, location, c.Logs.WindowDays, params})
}

func historyDir(scope string) (string, error) {
	if len(scope) != 64 || strings.Trim(scope, "0123456789abcdef") != "" {
		return "", fmt.Errorf("invalid assessment scope")
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "popcorn", "history", scope), nil
}

func historyFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasPrefix(entry.Name(), "scan-") && strings.HasSuffix(entry.Name(), ".json") {
			files = append(files, filepath.Join(dir, entry.Name()))
		}
	}
	return files, nil
}

func saveSnapshot(scope string, record snapshot) error {
	dir, err := historyDir(scope)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".partial-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(record)
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(tmp.Name(), filepath.Join(dir, fmt.Sprintf("scan-%019d.json", record.Saved.UnixNano()))); err != nil {
		return err
	}
	files, err := historyFiles(dir)
	if err != nil {
		return err
	}
	for len(files) > 20 {
		if err := os.Remove(files[0]); err != nil && !os.IsNotExist(err) {
			return err
		}
		files = files[1:]
	}
	return nil
}

func readSnapshot(path string) (snapshot, error) {
	var v snapshot
	b, err := os.ReadFile(path)
	if err != nil {
		return v, err
	}
	err = json.Unmarshal(b, &v)
	if err != nil || v.Saved.IsZero() || len(v.Rules) == 0 {
		return v, fmt.Errorf("unreadable local assessment history")
	}
	return v, nil
}

func (s *Server) changes(raw json.RawMessage) (any, error) {
	var a struct {
		ID       string `json:"assessment_id"`
		Target   string
		Since    string
		Remember bool
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Remember && a.ID == "" {
		return nil, fmt.Errorf("choose the current assessment_id before saving a local summary")
	}
	var since time.Time
	var err error
	if a.Since != "" {
		since, err = time.Parse(time.RFC3339, a.Since)
		if err != nil {
			return nil, fmt.Errorf("since must be RFC3339")
		}
	}
	var scope, target string
	var current snapshot
	if a.ID != "" {
		if err := s.requireLast(a.ID); err != nil {
			return nil, err
		}
		if a.Target != "" && a.Target != s.last.target.ID {
			return nil, fmt.Errorf("target differs from assessment")
		}
		scope, target, current = s.last.scope, s.last.target.ID, s.last.summary
	} else {
		cfg, err := s.workspaceConfig()
		if err != nil {
			return nil, err
		}
		t, err := cfg.Target(a.Target)
		if err != nil {
			return nil, err
		}
		scope, target = historyKey(cfg, t, cfg.EffectiveParameters(t.ID)), t.ID
	}
	dir, err := historyDir(scope)
	if err != nil {
		return nil, err
	}
	if a.Remember {
		if err := saveSnapshot(scope, current); err != nil {
			return nil, err
		}
	}
	files, err := historyFiles(dir)
	if err != nil {
		return nil, err
	}
	result := fields{"target": target, "status": "NO_BASELINE", "deployment": "UNKNOWN", "next": "Ask to remember one assessment locally, then compare a subsequent scan with the same scope. No AWS query was run by this tool."}
	if a.Remember {
		result["history_saved"] = true
		result["next"] = "Summary saved locally. Compare a later assessment of this same scope."
	}
	for i := len(files) - 1; i >= 0; i-- {
		v, err := readSnapshot(files[i])
		if err != nil {
			return nil, err
		}
		if current.Saved.IsZero() {
			current = v
			continue
		}
		if !v.Saved.Before(current.Saved) || (!since.IsZero() && v.Saved.After(since)) {
			continue
		}
		changed := map[string]fields{}
		added, missing := []string{}, []string{}
		common := 0
		for id, o := range current.Rules {
			prev, found := v.Rules[id]
			if !found {
				added = append(added, id)
				continue
			}
			common++
			if prev != o {
				changed[id] = fields{"previous": prev, "latest": o}
			}
		}
		if common == 0 {
			continue
		}
		for id := range v.Rules {
			if _, ok := current.Rules[id]; !ok {
				missing = append(missing, id)
			}
		}
		slices.Sort(added)
		slices.Sort(missing)
		result["status"] = "COMPARED"
		result["baseline_saved_at"] = v.Saved
		result["baseline_window_end_exclusive"] = v.End
		result["baseline_coverage_verified"] = v.Verified
		result["changed"] = changed
		result["first_evaluated"], result["not_rechecked"] = added, missing
		result["next"] = "Compare window dates and coverage. Fewer matches may reflect time, exceptions or missing data. Verify policies separately before claiming a deployment."
		break
	}
	if !current.Saved.IsZero() {
		result["latest"] = current
	}
	return result, nil
}
