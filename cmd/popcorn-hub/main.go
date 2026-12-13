package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/popcornsecurity/popcorn/internal/hub"
)

func main() {
	outDir := flag.String("out", "dist/hub", "Output directory for the generated static Kernel Hub")
	sourceDir := flag.String("source", "", "Optional custom popcorn-kernels directory (defaults to embedded catalog)")
	baseURL := flag.String("base-url", "https://www.popcornsecurity.org/kernels", "Canonical base URL for generated Hub pages")
	siteHome := flag.String("site-home", "/", "Site home URL")
	faviconURL := flag.String("favicon-url", "", "Optional favicon URL")
	repoURL := flag.String("repo-url", "", "Optional GitHub repository URL")
	repoRef := flag.String("repo-ref", "", "Optional Git commit SHA")
	_ = flag.String("source-archive", "", "Optional source archive path")
	_ = flag.String("contributors", "", "Optional contributors directory")
	flag.Parse()

	summary, err := hub.Generate(hub.Options{
		OutDir:     *outDir,
		SourceDir:  *sourceDir,
		BaseURL:    *baseURL,
		SiteHome:   *siteHome,
		FaviconURL: *faviconURL,
		RepoURL:    *repoURL,
		RepoRef:    *repoRef,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "popcorn-hub error: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stdout, "✓ Generated Popcorn Hub in %s (%d Kernel pages, %d Pack pages, %d total files)\n",
		summary.OutDir, summary.KernelPages, summary.PackPages, summary.TotalFiles)
}
