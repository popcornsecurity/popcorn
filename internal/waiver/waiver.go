package waiver

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/popcornsecurity/popcorn/internal/simulator"
	"gopkg.in/yaml.v3"
)

var reSlugID = regexp.MustCompile(`^[a-z0-9][a-z0-9-_]{1,62}$`)

// Waiver represents a Git-tracked, time-bound YAML exception for a specific Kernel.
type Waiver struct {
	ID         string    `yaml:"id" json:"id"`
	Kernel     string    `yaml:"kernel" json:"kernel"`
	Targets    []string  `yaml:"targets,omitempty" json:"targets,omitempty"` // target stage IDs, OU IDs, or account IDs (empty = all targets)
	Principals []string  `yaml:"principals" json:"principals"`               // IAM Role/User ARNs or scoped ARN patterns
	Accounts   []string  `yaml:"accounts,omitempty" json:"accounts,omitempty"`
	Owner      string    `yaml:"owner" json:"owner"`
	Ticket     string    `yaml:"ticket" json:"ticket"`
	Reason     string    `yaml:"reason" json:"reason"`
	CreatedAt  string    `yaml:"created_at,omitempty" json:"created_at,omitempty"`
	ExpiresAt  string    `yaml:"expires_at" json:"expires_at"` // Mandatory UTC RFC3339 timestamp
	FilePath   string    `yaml:"-" json:"file_path,omitempty"`
	ExpiryTime time.Time `yaml:"-" json:"-"`
}

func (w *Waiver) IsExpired(now time.Time) bool {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return !w.ExpiryTime.After(now.UTC())
}

func (w *Waiver) IsExpiringSoon(now time.Time, within time.Duration) bool {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if within <= 0 {
		within = 7 * 24 * time.Hour
	}
	return !w.IsExpired(now) && !w.ExpiryTime.After(now.UTC().Add(within))
}

// AppliesToTarget reports whether this waiver applies to a given target stage ID, AWS OU/Root ID, or member account list.
func (w *Waiver) AppliesToTarget(targetID, awsTargetID string, targetAccounts []string) bool {
	if len(w.Targets) == 0 {
		return true
	}
	accSet := map[string]bool{}
	for _, a := range targetAccounts {
		accSet[strings.TrimSpace(a)] = true
	}
	for _, t := range w.Targets {
		t = strings.TrimSpace(t)
		if t == "" || t == "*" {
			return true
		}
		if strings.EqualFold(t, targetID) || strings.EqualFold(t, awsTargetID) || accSet[t] {
			return true
		}
	}
	return false
}

type WaiverSet struct {
	All          []*Waiver `json:"all"`
	Active       []*Waiver `json:"active"`
	ExpiringSoon []*Waiver `json:"expiring_soon"`
	Expired      []*Waiver `json:"expired"`
}

// LoadDir reads and validates all YAML waiver files from dir (returning an empty WaiverSet if dir does not exist).
func LoadDir(dir string, now time.Time) (*WaiverSet, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ws := &WaiverSet{}
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ws, nil
		}
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("waivers path %q is not a directory", dir)
	}

	var files []string
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		lower := strings.ToLower(d.Name())
		if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
			if !d.Type().IsRegular() {
				return fmt.Errorf("waiver must be a regular file: %s", p)
			}
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)

	seenIDs := map[string]string{}
	for _, f := range files {
		w, err := ParseFile(f)
		if err != nil {
			return nil, err
		}
		if prev, dup := seenIDs[w.ID]; dup {
			return nil, fmt.Errorf("duplicate waiver id %q in %s and %s", w.ID, prev, f)
		}
		seenIDs[w.ID] = f
		ws.All = append(ws.All, w)
	}

	sort.Slice(ws.All, func(i, j int) bool {
		return ws.All[i].ID < ws.All[j].ID
	})

	for _, w := range ws.All {
		if w.IsExpired(now) {
			ws.Expired = append(ws.Expired, w)
		} else {
			ws.Active = append(ws.Active, w)
			if w.IsExpiringSoon(now, 7*24*time.Hour) {
				ws.ExpiringSoon = append(ws.ExpiringSoon, w)
			}
		}
	}
	return ws, nil
}

// ParseFile parses and validates a single waiver YAML file.
func ParseFile(path string) (*Waiver, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var w Waiver
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&w); err != nil {
		return nil, fmt.Errorf("parse waiver %s: %w", path, err)
	}
	w.FilePath = path
	if err := ValidateSyntax(&w); err != nil {
		return nil, fmt.Errorf("waiver %s: %w", path, err)
	}
	return &w, nil
}

// ValidateSyntax checks mandatory schema fields, UTC RFC3339 expires_at, and scoped IAM principal ARNs.
func ValidateSyntax(w *Waiver) error {
	w.ID = strings.TrimSpace(w.ID)
	if !reSlugID.MatchString(w.ID) {
		return fmt.Errorf("invalid waiver id %q (must match %s)", w.ID, reSlugID.String())
	}
	w.Kernel = strings.TrimSpace(w.Kernel)
	if w.Kernel == "" {
		return errors.New("missing kernel id")
	}
	w.Owner = strings.TrimSpace(w.Owner)
	if w.Owner == "" {
		return errors.New("missing owner")
	}
	w.Ticket = strings.TrimSpace(w.Ticket)
	if w.Ticket == "" {
		return errors.New("missing ticket reference")
	}
	w.Reason = strings.TrimSpace(w.Reason)
	if w.Reason == "" {
		return errors.New("missing reason")
	}
	w.ExpiresAt = strings.TrimSpace(w.ExpiresAt)
	if w.ExpiresAt == "" {
		return errors.New("missing mandatory expires_at UTC timestamp")
	}
	if !strings.HasSuffix(w.ExpiresAt, "Z") {
		return fmt.Errorf("expires_at %q must be in UTC ending with 'Z'", w.ExpiresAt)
	}
	parsedExp, err := time.Parse(time.RFC3339, w.ExpiresAt)
	if err != nil {
		return fmt.Errorf("invalid expires_at %q (expected RFC3339 UTC): %w", w.ExpiresAt, err)
	}
	w.ExpiryTime = parsedExp.UTC()

	if len(w.Principals) == 0 {
		return errors.New("waiver must specify at least one IAM principal ARN")
	}
	for i, p := range w.Principals {
		p = strings.TrimSpace(p)
		w.Principals[i] = p
		if err := ValidatePrincipalARN(p); err != nil {
			return err
		}
	}
	return nil
}

// ValidatePrincipalARN ensures waivers scope to real IAM role/user ARNs rather than overly broad wildcards.
func ValidatePrincipalARN(arn string) error {
	if arn == "" || arn == "*" {
		return fmt.Errorf("unscoped wildcard principal %q is prohibited in waivers", arn)
	}
	if !strings.HasPrefix(arn, "arn:aws:iam::") && !strings.HasPrefix(arn, "arn:aws-us-gov:iam::") && !strings.HasPrefix(arn, "arn:aws-cn:iam::") {
		return fmt.Errorf("waiver principal %q must be an IAM role/user ARN (arn:aws:iam::<account>:role/<name>)", arn)
	}
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || strings.TrimSpace(parts[5]) == "" || strings.TrimSpace(parts[5]) == "*" || strings.TrimSpace(parts[5]) == "role/*" {
		return fmt.Errorf("waiver principal %q is too broad; specify a concrete role or prefix", arn)
	}
	return nil
}

// ActiveFiltersForTarget converts active waivers for a target into simulator filters.
func (ws *WaiverSet) ActiveFiltersForTarget(targetID, awsTargetID string, targetAccounts []string, resolveCanonicalKernel func(string) string) []simulator.ActiveWaiverFilter {
	var out []simulator.ActiveWaiverFilter
	for _, w := range ws.Active {
		if !w.AppliesToTarget(targetID, awsTargetID, targetAccounts) {
			continue
		}
		kid := w.Kernel
		if resolveCanonicalKernel != nil {
			if resolved := resolveCanonicalKernel(kid); resolved != "" {
				kid = resolved
			}
		}
		out = append(out, simulator.ActiveWaiverFilter{
			WaiverID:   w.ID,
			KernelID:   kid,
			Principals: w.Principals,
			Accounts:   w.Accounts,
		})
	}
	return out
}

// ActiveForKernelAndTarget returns active waivers matching a specific canonical Kernel ID and target.
func (ws *WaiverSet) ActiveForKernelAndTarget(canonicalKernelID, targetID, awsTargetID string, targetAccounts []string, resolveCanonicalKernel func(string) string) []*Waiver {
	var out []*Waiver
	for _, w := range ws.Active {
		if !w.AppliesToTarget(targetID, awsTargetID, targetAccounts) {
			continue
		}
		kid := w.Kernel
		if resolveCanonicalKernel != nil {
			if resolved := resolveCanonicalKernel(kid); resolved != "" {
				kid = resolved
			}
		}
		if strings.EqualFold(kid, canonicalKernelID) {
			out = append(out, w)
		}
	}
	return out
}

type DraftInput struct {
	ID         string
	KernelID   string
	Targets    []string
	Principals []string
	Owner      string
	Ticket     string
	Reason     string
	Duration   time.Duration // defaults to 30 days
	Now        time.Time
}

// WriteDraft creates, validates, and writes a time-bound waiver YAML file to waiversDir/<id>.yaml.
func WriteDraft(waiversDir string, in DraftInput) (*Waiver, string, error) {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	dur := in.Duration
	if dur <= 0 {
		dur = 30 * 24 * time.Hour
	}

	id := strings.TrimSpace(in.ID)
	if id == "" {
		shortKernel := strings.TrimPrefix(in.KernelID, "aws/")
		targetPrefix := "org"
		if len(in.Targets) > 0 && in.Targets[0] != "" {
			targetPrefix = sanitizeIDSegment(in.Targets[0])
		}
		id = fmt.Sprintf("%s-%s", targetPrefix, sanitizeIDSegment(shortKernel))
		if len(id) > 60 {
			id = id[:60]
		}
	}

	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = fmt.Sprintf("Temporary exception for %s", in.KernelID)
	}

	w := &Waiver{
		ID:         id,
		Kernel:     in.KernelID,
		Targets:    in.Targets,
		Principals: in.Principals,
		Owner:      in.Owner,
		Ticket:     in.Ticket,
		Reason:     reason,
		CreatedAt:  now.Truncate(time.Second).Format(time.RFC3339),
		ExpiresAt:  now.Add(dur).Truncate(time.Second).Format(time.RFC3339),
	}
	if err := ValidateSyntax(w); err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(waiversDir, 0o755); err != nil {
		return nil, "", err
	}
	dest := filepath.Join(waiversDir, w.ID+".yaml")
	raw, err := yaml.Marshal(w)
	if err != nil {
		return nil, "", err
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, "", err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return nil, "", err
	}
	if err := f.Close(); err != nil {
		return nil, "", err
	}
	w.FilePath = dest
	return w, dest, nil
}

func sanitizeIDSegment(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteRune('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}
