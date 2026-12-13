package hub_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/popcornsecurity/popcorn/internal/hub"
)

func TestGenerateStaticHub(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "hub")
	summary, err := hub.Generate(hub.Options{
		OutDir:  outDir,
		BaseURL: "https://www.popcornsecurity.org/kernels",
	})
	if err != nil {
		t.Fatalf("hub.Generate failed: %v", err)
	}
	if summary.KernelPages != 29 {
		t.Fatalf("expected 29 Kernel pages, got %d", summary.KernelPages)
	}
	if summary.PackPages != 6 {
		t.Fatalf("expected 6 Pack pages, got %d", summary.PackPages)
	}

	// Verify Nutrition Label page for enforce-ec2-imdsv2
	imdsPage, err := os.ReadFile(filepath.Join(outDir, "aws", "enforce-ec2-imdsv2", "index.html"))
	if err != nil {
		t.Fatalf("read enforce-ec2-imdsv2 index.html: %v", err)
	}
	if !strings.Contains(string(imdsPage), "Kernel Facts") || !strings.Contains(string(imdsPage), "155 bytes") {
		t.Fatalf("expected Nutrition Label with 155 bytes in enforce-ec2-imdsv2 page")
	}

	// Verify search-index.json has 29 searchable Kernel entries
	idxRaw, err := os.ReadFile(filepath.Join(outDir, "search-index.json"))
	if err != nil {
		t.Fatalf("read search-index.json: %v", err)
	}
	var entries []hub.SearchIndexEntry
	if err := json.Unmarshal(idxRaw, &entries); err != nil {
		t.Fatalf("unmarshal search-index.json: %v", err)
	}
	if len(entries) != 29 {
		t.Fatalf("expected 29 entries in search-index.json, got %d", len(entries))
	}

	// Verify llms.txt and sitemap.xml
	llmsRaw, err := os.ReadFile(filepath.Join(outDir, "llms.txt"))
	if err != nil {
		t.Fatalf("read llms.txt: %v", err)
	}
	if !strings.Contains(string(llmsRaw), "https://www.popcornsecurity.org/kernels/aws/sqs-enforce-tls/SKILL.md") {
		t.Fatalf("expected sqs-enforce-tls SKILL.md link in llms.txt")
	}
}

func TestHubSourceLinks(t *testing.T) {
	dir := t.TempDir()
	repo := "https://github.com/popcornsecurity/popcorn"
	if _, err := hub.Generate(hub.Options{OutDir: dir, RepoURL: repo, RepoRef: "v0.2.3"}); err != nil {
		t.Fatal(err)
	}
	for page, path := range map[string]string{
		"":                       "",
		"aws/enforce-ec2-imdsv2": "popcorn-kernels/kernels/aws/scp/enforce-ec2-imdsv2/SKILL.md",
		"aws/sqs-enforce-tls":    "popcorn-kernels/kernels/aws/rcp/sqs-enforce-tls/SKILL.md",
		"packs/aws-top-25":       "popcorn-kernels/packs/aws-top-25.yaml",
		"contribute":             "CONTRIBUTING.md",
	} {
		data, err := os.ReadFile(filepath.Join(dir, page, "index.html"))
		if err != nil {
			t.Fatal(err)
		}
		url := repo
		if path != "" {
			url += "/blob/v0.2.3/" + path
		}
		if !strings.Contains(string(data), `href="`+url+`"`) {
			t.Errorf("%s missing link to %s", page, url)
		}
	}
}

func TestHubConfinesWrites(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "static")); err != nil {
		t.Fatal(err)
	}
	if _, err := hub.Generate(hub.Options{OutDir: dir}); err == nil {
		t.Fatal("accepted destination outside output directory")
	}
}
