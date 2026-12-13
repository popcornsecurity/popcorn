package kernel

import (
	"database/sql"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"gopkg.in/yaml.v3"
)

type FixtureReport struct {
	KernelID    string `json:"kernel_id"`
	Confidence  string `json:"confidence"`
	CasesRun    int    `json:"cases_run"`
	CasesPassed int    `json:"cases_passed"`
}

// RunAllFixtures validates every Kernel's policy rendering, SQL matcher, prefilter soundness, and tests.yaml fixtures in DuckDB.
func RunAllFixtures(cat *Catalog) ([]FixtureReport, error) {
	kernels, err := cat.ListKernels("")
	if err != nil {
		return nil, err
	}
	db, err := OpenInMemoryDuckDB()
	if err != nil {
		return nil, err
	}
	defer db.Close()

	reports := make([]FixtureReport, 0, len(kernels))
	for _, k := range kernels {
		rep, err := RunKernelFixture(db, cat.FS(), k)
		if err != nil {
			return nil, err
		}
		reports = append(reports, rep)
	}
	return reports, nil
}

// RunKernelFixture executes the tests.yaml suite for a single Kernel against an initialized DuckDB connection.
func RunKernelFixture(db *sql.DB, fsys fs.FS, k *Kernel) (FixtureReport, error) {
	rep := FixtureReport{
		KernelID:   k.ID,
		Confidence: string(k.Confidence),
	}
	testPath := path.Join(path.Dir(k.SourcePath), "tests.yaml")
	raw, err := fs.ReadFile(fsys, testPath)
	if err != nil {
		return rep, fmt.Errorf("%s: missing or unreadable fixture file %s: %w", k.ID, testPath, err)
	}

	var suite FixtureSuite
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&suite); err != nil {
		return rep, fmt.Errorf("%s: parse %s: %w", k.ID, testPath, err)
	}

	baseParams := make(map[string]any, len(k.Parameters))
	for pname, pspec := range k.Parameters {
		if pspec.Default != nil {
			baseParams[pname] = pspec.Default
		} else if pspec.Example != nil {
			baseParams[pname] = pspec.Example
		}
	}
	for pname, pval := range suite.Parameters {
		baseParams[pname] = pval
	}

	if _, _, err := k.RenderPolicy(baseParams); err != nil {
		return rep, fmt.Errorf("%s: RenderPolicy failed: %w", k.ID, err)
	}

	if k.Confidence == ConfidenceStatic {
		sqlStr, err := k.RenderMatcherSQL(baseParams)
		if err != nil {
			return rep, fmt.Errorf("%s: Static RenderMatcherSQL failed: %w", k.ID, err)
		}
		if sqlStr != "" {
			return rep, fmt.Errorf("%s: Static kernel returned non-empty SQL", k.ID)
		}
		if len(suite.Cases) == 0 {
			return rep, fmt.Errorf("%s: Static kernel must include at least 1 verification case in %s", k.ID, testPath)
		}
		for _, tc := range suite.Cases {
			rep.CasesRun++
			if tc.ExpectMatch {
				return rep, fmt.Errorf("%s case %q: Static kernel cannot have expect_match=true", k.ID, tc.Name)
			}
			rep.CasesPassed++
		}
		return rep, nil
	}

	if len(suite.Cases) < 5 {
		return rep, fmt.Errorf("%s: %s requires at least 5 fixture cases (2 positive, 2 negative, 1 pre-denied), got %d", k.ID, testPath, len(suite.Cases))
	}

	posCount := 0
	negCount := 0
	preDeniedCount := 0

	prefilterSQL := k.RenderPrefilterSQL()

	for idx, tc := range suite.Cases {
		rep.CasesRun++
		caseParams := make(map[string]any, len(baseParams))
		for pk, pv := range baseParams {
			caseParams[pk] = pv
		}
		for pk, pv := range tc.Parameters {
			caseParams[pk] = pv
		}

		matcherSQL, err := k.RenderMatcherSQL(caseParams)
		if err != nil {
			return rep, fmt.Errorf("%s case %q: RenderMatcherSQL: %w", k.ID, tc.Name, err)
		}

		if _, err := db.Exec(`DELETE FROM cloudtrail_events`); err != nil {
			return rep, fmt.Errorf("%s: reset cloudtrail_events: %w", k.ID, err)
		}
		if err := InsertCloudTrailEvents(db, "cloudtrail_events", []map[string]any{tc.Event}); err != nil {
			return rep, fmt.Errorf("%s case #%d (%s): insert event: %w", k.ID, idx+1, tc.Name, err)
		}

		var count int
		q := fmt.Sprintf("SELECT COUNT(*) FROM cloudtrail_events WHERE (%s)", matcherSQL)
		if err := db.QueryRow(q).Scan(&count); err != nil {
			return rep, fmt.Errorf("%s case %q: query failed (%s): %w", k.ID, tc.Name, q, err)
		}
		matched := count > 0
		if matched != tc.ExpectMatch {
			return rep, fmt.Errorf("%s case %q: expected match=%v, got match=%v", k.ID, tc.Name, tc.ExpectMatch, matched)
		}

		if tc.ExpectMatch {
			posCount++
			var pfCount int
			pfQuery := fmt.Sprintf("SELECT COUNT(*) FROM cloudtrail_events WHERE (%s) AND (%s)", prefilterSQL, matcherSQL)
			if err := db.QueryRow(pfQuery).Scan(&pfCount); err != nil {
				return rep, fmt.Errorf("%s case %q: prefilter query failed: %w", k.ID, tc.Name, err)
			}
			if pfCount == 0 {
				return rep, fmt.Errorf("%s case %q: event_prefilter (%s) dropped a positive match!", k.ID, tc.Name, prefilterSQL)
			}
		} else {
			negCount++
			if ec, ok := tc.Event["errorCode"]; ok && ec != nil && strings.TrimSpace(fmt.Sprintf("%v", ec)) != "" {
				preDeniedCount++
			}
		}
		rep.CasesPassed++
	}

	if posCount < 2 {
		return rep, fmt.Errorf("%s: fixtures need at least 2 positive cases, got %d", k.ID, posCount)
	}
	if negCount < 2 {
		return rep, fmt.Errorf("%s: fixtures need at least 2 negative cases, got %d", k.ID, negCount)
	}
	if preDeniedCount < 1 {
		return rep, fmt.Errorf("%s: fixtures must include at least 1 pre-denied (errorCode != NULL) negative case", k.ID)
	}

	return rep, nil
}
