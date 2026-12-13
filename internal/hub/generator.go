package hub

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/popcornsecurity/popcorn/internal/kernel"
	popcornkernels "github.com/popcornsecurity/popcorn/popcorn-kernels"
	"gopkg.in/yaml.v3"
)

type Options struct {
	OutDir     string
	SourceDir  string
	BaseURL    string
	SiteHome   string
	FaviconURL string
	RepoURL    string
	RepoRef    string
}

type SearchIndexEntry struct {
	ID                 string   `json:"id"`
	FullID             string   `json:"full_id"`
	Slug               string   `json:"slug"`
	ShortSlug          string   `json:"short_slug"`
	Title              string   `json:"title"`
	Summary            string   `json:"summary"`
	Provider           string   `json:"provider"`
	Target             string   `json:"target"`
	Category           string   `json:"category"`
	Confidence         string   `json:"confidence"`
	Severity           string   `json:"severity"`
	ByteCost           int      `json:"byte_cost"`
	KnownFootguns      []string `json:"known_footguns,omitempty"`
	ComplianceMappings []string `json:"compliance_mappings,omitempty"`
	Packs              []string `json:"packs,omitempty"`
	URL                string   `json:"url"`
	RawSkillURL        string   `json:"raw_skill_url"`
}

type BuildSummary struct {
	OutDir      string `json:"out_dir"`
	KernelPages int    `json:"kernel_pages"`
	PackPages   int    `json:"pack_pages"`
	TotalFiles  int    `json:"total_files"`
}

// Generate renders the static Popcorn Kernel Hub (Nutrition Label pages, pack pages, search-index.json, sitemap.xml, and llms.txt).
func Generate(opts Options) (*BuildSummary, error) {
	if strings.TrimSpace(opts.OutDir) == "" {
		opts.OutDir = "dist/hub"
	}
	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		baseURL = "https://www.popcornsecurity.org/kernels"
	}
	opts.BaseURL = baseURL
	if opts.RepoURL == "" && opts.SourceDir == "" {
		opts.RepoURL = "https://github.com/popcornsecurity/popcorn"
	}
	opts.RepoURL = strings.TrimRight(opts.RepoURL, "/")
	if opts.RepoRef == "" {
		opts.RepoRef = "main"
	}
	if opts.SiteHome == "" {
		opts.SiteHome = baseURL + "/"
	}

	var cat *kernel.Catalog
	var err error
	if strings.TrimSpace(opts.SourceDir) == "" {
		cat, err = kernel.LoadCatalogFromFS(popcornkernels.FS)
	} else {
		cat, err = kernel.LoadCatalogFromDir(opts.SourceDir)
	}
	if err != nil {
		return nil, err
	}

	kernels, err := cat.ListKernels("")
	if err != nil {
		return nil, err
	}
	packs := cat.ListPacks()

	// Map each Kernel ID to the packs containing it
	kernelPacks := map[string][]string{}
	for _, pk := range packs {
		for _, kid := range pk.Kernels {
			kernelPacks[kid] = append(kernelPacks[kid], pk.ID)
		}
	}

	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(opts.OutDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	totalFiles := 0
	writeFile := func(rel string, data []byte) error {
		dest := filepath.FromSlash(rel)
		if err := root.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if err := root.WriteFile(dest, data, 0o644); err != nil {
			return err
		}
		totalFiles++
		return nil
	}

	if err := writeFile("static/hub.css", []byte(hubStylesCSS())); err != nil {
		return nil, err
	}

	var indexEntries []SearchIndexEntry
	var sitemapURLs []string
	sitemapURLs = append(sitemapURLs, baseURL+"/", baseURL+"/contribute/")

	// 1. Render individual Kernel Nutrition Label HTML pages + raw SKILL.md downloads
	for _, k := range kernels {
		kSlugPath := fmt.Sprintf("%s/%s", k.Provider, k.ShortSlug)
		pageURL := fmt.Sprintf("%s/%s/", baseURL, kSlugPath)
		skillURL := fmt.Sprintf("%s/%s/SKILL.md", baseURL, kSlugPath)
		sitemapURLs = append(sitemapURLs, pageURL)

		pList := kernelPacks[k.ID]
		indexEntries = append(indexEntries, SearchIndexEntry{
			ID:                 k.ID,
			FullID:             k.FullID,
			Slug:               k.Slug,
			ShortSlug:          k.ShortSlug,
			Title:              k.Title,
			Summary:            k.Summary,
			Provider:           k.Provider,
			Target:             string(k.Target),
			Category:           k.Category,
			Confidence:         string(k.Confidence),
			Severity:           k.Severity,
			ByteCost:           k.ByteCost,
			KnownFootguns:      k.KnownFootguns,
			ComplianceMappings: k.ComplianceMappings,
			Packs:              pList,
			URL:                pageURL,
			RawSkillURL:        skillURL,
		})

		pageHTML := renderKernelPage(k, pList, opts)
		if err := writeFile(kSlugPath+"/index.html", []byte(pageHTML)); err != nil {
			return nil, err
		}
		if err := writeFile(kSlugPath+"/SKILL.md", []byte(k.RawMarkdown)); err != nil {
			return nil, err
		}
	}

	// 2. Render Goal Pack pages + raw pack YAML manifests
	for _, pk := range packs {
		packKernels, err := cat.ListKernels(pk.ID)
		if err != nil {
			return nil, err
		}
		packPath := fmt.Sprintf("packs/%s", pk.ID)
		sitemapURLs = append(sitemapURLs, fmt.Sprintf("%s/%s/", baseURL, packPath))

		packHTML := renderPackPage(pk, packKernels, opts)
		if err := writeFile(packPath+"/index.html", []byte(packHTML)); err != nil {
			return nil, err
		}
		rawYAML, err := yaml.Marshal(pk)
		if err != nil {
			return nil, err
		}
		if err := writeFile(fmt.Sprintf("%s/%s.yaml", packPath, pk.ID), rawYAML); err != nil {
			return nil, err
		}
	}

	// 3. Render Contribute guide
	contribMD := renderContributeMarkdown()
	if err := writeFile("contribute/README.md", []byte(contribMD)); err != nil {
		return nil, err
	}
	if err := writeFile("contribute/index.html", []byte(renderContributeHTML(opts))); err != nil {
		return nil, err
	}

	// 4. Render search-index.json
	searchRaw, err := json.MarshalIndent(indexEntries, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeFile("search-index.json", append(searchRaw, '\n')); err != nil {
		return nil, err
	}

	// 5. Render Catalog homepage (index.html)
	if err := writeFile("index.html", []byte(renderCatalogIndexHTML(kernels, packs, opts))); err != nil {
		return nil, err
	}

	// 6. Render sitemap.xml and llms.txt
	sort.Strings(sitemapURLs)
	if err := writeFile("sitemap.xml", []byte(renderSitemapXML(sitemapURLs))); err != nil {
		return nil, err
	}
	if err := writeFile("llms.txt", []byte(renderLLMsTxt(indexEntries, packs, opts))); err != nil {
		return nil, err
	}

	return &BuildSummary{
		OutDir:      opts.OutDir,
		KernelPages: len(kernels),
		PackPages:   len(packs),
		TotalFiles:  totalFiles,
	}, nil
}

func sourceLink(opts Options, file string) string {
	if opts.RepoURL == "" {
		return ""
	}
	href := opts.RepoURL
	if file != "" {
		href += "/blob/" + opts.RepoRef + "/" + file
	}
	return `<a href="` + html.EscapeString(href) + `">View on GitHub</a>`
}

func renderKernelPage(k *kernel.Kernel, packs []string, opts Options) string {
	pageURL := fmt.Sprintf("%s/%s/%s/", opts.BaseURL, k.Provider, k.ShortSlug)
	skillURL := fmt.Sprintf("%s/%s/%s/SKILL.md", opts.BaseURL, k.Provider, k.ShortSlug)
	cssURL := fmt.Sprintf("%s/static/hub.css", opts.BaseURL)

	var footgunsHTML strings.Builder
	for _, fg := range k.KnownFootguns {
		footgunsHTML.WriteString("<li>" + html.EscapeString(fg) + "</li>")
	}
	if footgunsHTML.Len() == 0 {
		footgunsHTML.WriteString("<li>None recorded.</li>")
	}

	var packsHTML strings.Builder
	for _, pid := range packs {
		pURL := fmt.Sprintf("%s/packs/%s/", opts.BaseURL, pid)
		packsHTML.WriteString(fmt.Sprintf(`<a class="pill" href="%s">%s</a> `, html.EscapeString(pURL), html.EscapeString(pid)))
	}

	matcherSection := `<p class="muted">Static guardrail — skips historical CloudTrail SQL simulation and requires manual transport/client review.</p>`
	if k.RawMatcherSQL != "" {
		matcherSection = fmt.Sprintf("<pre><code>%s</code></pre>", html.EscapeString(k.RawMatcherSQL))
	}

	playbookLines := strings.Split(k.RolloutPlaybook, "\n")
	var pbHTML strings.Builder
	pbHTML.WriteString("<ul>")
	for _, line := range playbookLines {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "-"))
		if trimmed != "" {
			pbHTML.WriteString("<li>" + html.EscapeString(trimmed) + "</li>")
		}
	}
	pbHTML.WriteString("</ul>")

	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s (%s) — Popcorn Kernel Hub</title>
  <meta name="description" content="%s">
  <link rel="canonical" href="%s">
  <link rel="alternate" type="text/markdown" href="%s">
  <link rel="stylesheet" href="%s">
</head>
<body>
  <header class="topbar">
    <a class="brand" href="%s/">🍿 Popcorn Hub</a>
    <nav>
      <a href="%s/">All Kernels</a>
      <a href="%s/contribute/">Write a Kernel</a>
      <a href="%s">Download SKILL.md</a>
      %s
    </nav>
  </header>
  <main class="container">
    <div class="grid-two">
      <section>
        <p class="eyebrow">AWS %s GUARDRAIL</p>
        <h1>%s</h1>
        <p class="lead">%s</p>
        <div class="pack-pills">%s</div>

        <h2>Run Locally or in Claude Code / Codex</h2>
        <pre><code>popcorn dry-run %s</code></pre>

        <h2>AWS Organizations Policy Statement</h2>
        <pre><code>%s</code></pre>

        <h2>Single-Pass CloudTrail SQL Matcher</h2>
        %s

        <h2>Rollout Playbook</h2>
        %s
      </section>

      <aside>
        <article class="nutrition-label" aria-label="Kernel Facts Nutrition Label">
          <div class="nl-title">Kernel Facts</div>
          <div class="nl-id"><code>%s</code></div>
          <div class="nl-sub">Target: AWS Organizations %s · Category: %s</div>
          <hr class="nl-thick">
          <div class="nl-row">
            <span>Confidence</span>
            <strong class="conf-%s">%s</strong>
          </div>
          <div class="nl-row">
            <span>Source Statement</span>
            <strong>%d bytes</strong>
          </div>
          <div class="nl-row">
            <span>Severity</span>
            <strong>%s</strong>
          </div>
          <hr class="nl-thin">
          <div class="nl-block">
            <strong>Known Footguns</strong>
            <ul>%s</ul>
          </div>
          <div class="nl-block">
            <strong>One-Line Dry-Run</strong>
            <code>popcorn dry-run %s</code>
          </div>
        </article>
      </aside>
    </div>
  </main>
</body>
</html>
`,
		html.EscapeString(k.Title), html.EscapeString(k.ID),
		html.EscapeString(k.Summary),
		html.EscapeString(pageURL),
		html.EscapeString(skillURL),
		html.EscapeString(cssURL),
		html.EscapeString(opts.BaseURL),
		html.EscapeString(opts.BaseURL),
		html.EscapeString(opts.BaseURL),
		html.EscapeString(skillURL),
		sourceLink(opts, "popcorn-kernels/"+k.SourcePath),
		strings.ToUpper(string(k.Target)),
		html.EscapeString(k.Title),
		html.EscapeString(k.Summary),
		packsHTML.String(),
		html.EscapeString(k.ID),
		html.EscapeString(k.RawPolicyJSON),
		matcherSection,
		pbHTML.String(),
		html.EscapeString(k.ID),
		strings.ToUpper(string(k.Target)), html.EscapeString(k.Category),
		strings.ToLower(string(k.Confidence)), html.EscapeString(string(k.Confidence)),
		k.ByteCost,
		html.EscapeString(k.Severity),
		footgunsHTML.String(),
		html.EscapeString(k.ID),
	)
}

func renderPackPage(pk *kernel.Pack, kernels []*kernel.Kernel, opts Options) string {
	pageURL := fmt.Sprintf("%s/packs/%s/", opts.BaseURL, pk.ID)
	yamlURL := fmt.Sprintf("%s/packs/%s/%s.yaml", opts.BaseURL, pk.ID, pk.ID)
	cssURL := fmt.Sprintf("%s/static/hub.css", opts.BaseURL)

	totalBytes := 0
	var rows strings.Builder
	for _, k := range kernels {
		totalBytes += k.ByteCost
		kURL := fmt.Sprintf("%s/%s/%s/", opts.BaseURL, k.Provider, k.ShortSlug)
		rows.WriteString(fmt.Sprintf(`<tr>
  <td><a href="%s"><code>%s</code></a></td>
  <td>%s</td>
  <td><span class="badge">%s</span></td>
  <td><strong class="conf-%s">%s</strong></td>
  <td>%d B</td>
</tr>`,
			html.EscapeString(kURL),
			html.EscapeString(k.ID),
			html.EscapeString(k.Title),
			strings.ToUpper(string(k.Target)),
			strings.ToLower(string(k.Confidence)),
			html.EscapeString(string(k.Confidence)),
			k.ByteCost,
		))
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s — Popcorn Goal Pack</title>
  <meta name="description" content="%s">
  <link rel="canonical" href="%s">
  <link rel="stylesheet" href="%s">
</head>
<body>
  <header class="topbar">
    <a class="brand" href="%s/">🍿 Popcorn Hub</a>
    <nav>
      <a href="%s/">All Kernels</a>
      <a href="%s">Download %s.yaml</a>
      %s
    </nav>
  </header>
  <main class="container">
    <p class="eyebrow">GOAL-BASED STARTER PACK · %d KERNELS · %d SOURCE BYTES</p>
    <h1>%s</h1>
    <p class="lead">%s</p>
    <pre><code>popcorn dry-run --pack %s</code></pre>
    <table>
      <thead>
        <tr><th>Kernel</th><th>Title</th><th>Target</th><th>Confidence</th><th>Bytes</th></tr>
      </thead>
      <tbody>
        %s
      </tbody>
    </table>
  </main>
</body>
</html>
`,
		html.EscapeString(pk.Title),
		html.EscapeString(pk.Description),
		html.EscapeString(pageURL),
		html.EscapeString(cssURL),
		html.EscapeString(opts.BaseURL),
		html.EscapeString(opts.BaseURL),
		html.EscapeString(yamlURL), html.EscapeString(pk.ID),
		sourceLink(opts, "popcorn-kernels/packs/"+pk.ID+".yaml"),
		len(kernels), totalBytes,
		html.EscapeString(pk.Title),
		html.EscapeString(pk.Description),
		html.EscapeString(pk.ID),
		rows.String(),
	)
}

func renderCatalogIndexHTML(kernels []*kernel.Kernel, packs []*kernel.Pack, opts Options) string {
	pageURL := opts.BaseURL + "/"
	cssURL := opts.BaseURL + "/static/hub.css"

	var packCards strings.Builder
	for _, pk := range packs {
		pURL := fmt.Sprintf("%s/packs/%s/", opts.BaseURL, pk.ID)
		packCards.WriteString(fmt.Sprintf(`<a class="card" href="%s">
  <div class="card-kicker">%d Kernels</div>
  <h3>%s</h3>
  <p>%s</p>
  <code>popcorn dry-run --pack %s</code>
</a>`,
			html.EscapeString(pURL),
			len(pk.Kernels),
			html.EscapeString(pk.Title),
			html.EscapeString(pk.Description),
			html.EscapeString(pk.ID),
		))
	}

	var rows strings.Builder
	for _, k := range kernels {
		kURL := fmt.Sprintf("%s/%s/%s/", opts.BaseURL, k.Provider, k.ShortSlug)
		rows.WriteString(fmt.Sprintf(`<tr data-kernel-row data-search="%s %s %s %s %s">
  <td><a href="%s"><code>%s</code></a></td>
  <td>%s</td>
  <td><span class="badge">%s</span></td>
  <td>%s</td>
  <td><strong class="conf-%s">%s</strong></td>
  <td>%d B</td>
</tr>`,
			html.EscapeString(strings.ToLower(k.ID)),
			html.EscapeString(strings.ToLower(k.Title)),
			html.EscapeString(strings.ToLower(k.Category)),
			html.EscapeString(strings.ToLower(string(k.Target))),
			html.EscapeString(strings.ToLower(string(k.Confidence))),
			html.EscapeString(kURL),
			html.EscapeString(k.ID),
			html.EscapeString(k.Title),
			strings.ToUpper(string(k.Target)),
			html.EscapeString(k.Category),
			strings.ToLower(string(k.Confidence)),
			html.EscapeString(string(k.Confidence)),
			k.ByteCost,
		))
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Popcorn Kernel Hub — Preventive AWS SCP &amp; RCP Guardrails</title>
  <meta name="description" content="Open-source AWS Service Control Policy and Resource Control Policy Kernels with deterministic CloudTrail dry-run SQL and rollout playbooks.">
  <link rel="canonical" href="%s">
  <link rel="stylesheet" href="%s">
</head>
<body>
  <header class="topbar">
    <a class="brand" href="%s/">🍿 Popcorn Hub</a>
    <nav>
      <a href="#packs">Starter Packs</a>
      <a href="%s/search-index.json">JSON Index</a>
      <a href="%s/llms.txt">llms.txt</a>
      <a href="%s/contribute/">Write a Kernel</a>
      %s
    </nav>
  </header>
  <main class="container">
    <p class="eyebrow">OPEN-SOURCE PREVENTIVE CLOUD SECURITY</p>
    <h1>Popcorn Kernel Catalog</h1>
    <p class="lead">%d deterministic AWS Organizations SCP &amp; RCP guardrails, each bundled with single-pass CloudTrail dry-run SQL, telemetry honesty ratings, and rollout playbooks.</p>

    <section id="packs">
      <h2>Goal-Based Starter Packs</h2>
      <div class="cards">%s</div>
    </section>

    <section id="catalog">
      <h2>All %d Kernels</h2>
      <input class="search-box" type="search" id="kernel-filter" placeholder="Filter Kernels by ID, service, category, SCP/RCP, or confidence..." aria-label="Filter Kernels">
      <table>
        <thead>
          <tr><th>Kernel ID</th><th>Title</th><th>Target</th><th>Category</th><th>Confidence</th><th>Source Bytes</th></tr>
        </thead>
        <tbody>
          %s
        </tbody>
      </table>
    </section>
  </main>
  <script>
    const input = document.getElementById('kernel-filter');
    const rows = Array.from(document.querySelectorAll('[data-kernel-row]'));
    if (input) {
      input.addEventListener('input', () => {
        const q = input.value.trim().toLowerCase();
        for (const r of rows) {
          r.hidden = q !== '' && !r.dataset.search.includes(q);
        }
      });
    }
  </script>
</body>
</html>
`,
		html.EscapeString(pageURL),
		html.EscapeString(cssURL),
		html.EscapeString(opts.BaseURL),
		html.EscapeString(opts.BaseURL),
		html.EscapeString(opts.BaseURL),
		html.EscapeString(opts.BaseURL),
		sourceLink(opts, ""),
		len(kernels),
		packCards.String(),
		len(kernels),
		rows.String(),
	)
}

func renderContributeMarkdown() string {
	return `# Writing a Popcorn Kernel (SKILL.md)

Every Popcorn Kernel bundles a deterministic AWS Organizations SCP or RCP statement, a single-pass CloudTrail SQL matcher, an explicit telemetry confidence rating (` + "`Exact` | `Partial` | `Static`" + `), and an operational Rollout Playbook.

## Determinism & Confidence Criteria

1. **Exact**: CloudTrail management events carry every field needed to reproduce the IAM deny when log coverage is verified.
2. **Partial**: CloudTrail omits runtime defaults, historical resource tags, or organization membership context (` + "`aws:PrincipalOrgID`" + `). Zero hits still require review.
3. **Static**: CloudTrail management trails do not observe the evaluated plane (e.g., SQS transport TLS); Popcorn skips SQL simulation and requires manual client verification.

## Fixture Validation

Place ` + "`tests.yaml`" + ` next to ` + "`SKILL.md`" + ` with at least 2 positive matches, 2 negative non-matches, and 1 pre-denied (` + "`errorCode`" + ` set) event, then run:

` + "```sh\npopcorn kernels test\n```\n"
}

func renderContributeHTML(opts Options) string {
	pageURL := opts.BaseURL + "/contribute/"
	mdURL := opts.BaseURL + "/contribute/README.md"
	cssURL := opts.BaseURL + "/static/hub.css"
	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Write a Kernel — Popcorn Kernel Hub</title>
  <meta name="description" content="Author and fixture-test deterministic Popcorn Kernels in SKILL.md format.">
  <link rel="canonical" href="%s">
  <link rel="alternate" type="text/markdown" href="%s">
  <link rel="stylesheet" href="%s">
</head>
<body>
  <header class="topbar">
    <a class="brand" href="%s/">🍿 Popcorn Hub</a>
    <nav>
      <a href="%s/">All Kernels</a>
      <a href="%s">SKILL.md Spec (Markdown)</a>
      %s
    </nav>
  </header>
  <main class="container">
    <h1>Contribute a Popcorn Kernel</h1>
    <p class="lead">Every Kernel pairs a deterministic AWS SCP/RCP JSON statement with an embedded DuckDB-tested CloudTrail SQL predicate and an honest confidence badge.</p>
    <pre><code>%s</code></pre>
  </main>
</body>
</html>
`,
		html.EscapeString(pageURL),
		html.EscapeString(mdURL),
		html.EscapeString(cssURL),
		html.EscapeString(opts.BaseURL),
		html.EscapeString(opts.BaseURL),
		html.EscapeString(mdURL),
		sourceLink(opts, "CONTRIBUTING.md"),
		html.EscapeString(renderContributeMarkdown()),
	)
}

func renderSitemapXML(urls []string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
	for _, u := range urls {
		b.WriteString("  <url><loc>" + html.EscapeString(u) + "</loc></url>\n")
	}
	b.WriteString("</urlset>\n")
	return b.String()
}

func renderLLMsTxt(entries []SearchIndexEntry, packs []*kernel.Pack, opts Options) string {
	var b strings.Builder
	b.WriteString("# Popcorn Kernel Hub\n\n")
	b.WriteString("> Open-source AWS Service Control Policy (SCP) and Resource Control Policy (RCP) Kernels with single-pass CloudTrail dry-run SQL, telemetry confidence badges (Exact, Partial, Static), and Terraform compilation.\n\n")
	b.WriteString("## Catalog & Metadata\n\n")
	if opts.RepoURL != "" {
		fmt.Fprintf(&b, "- [Source on GitHub](%s)\n", opts.RepoURL)
	}
	b.WriteString(fmt.Sprintf("- [Kernel Hub Catalog](%s/)\n", opts.BaseURL))
	b.WriteString(fmt.Sprintf("- [Searchable Kernel Index (JSON)](%s/search-index.json)\n", opts.BaseURL))
	b.WriteString(fmt.Sprintf("- [SKILL.md Contribution Spec](%s/contribute/README.md)\n\n", opts.BaseURL))

	b.WriteString("## Goal-Based Starter Packs\n\n")
	for _, pk := range packs {
		b.WriteString(fmt.Sprintf("- [%s — %s (YAML)](%s/packs/%s/%s.yaml)\n", pk.ID, pk.Title, opts.BaseURL, pk.ID, pk.ID))
	}
	b.WriteString("\n## Kernel SKILL.md Sources\n\n")
	for _, e := range entries {
		b.WriteString(fmt.Sprintf("- [%s (%s, %s)](%s)\n", e.Title, strings.ToUpper(e.Target), e.Confidence, e.RawSkillURL))
	}
	return b.String()
}

func hubStylesCSS() string {
	return `:root {
  --bg: #fffdf8;
  --fg: #18141a;
  --muted: #5d5663;
  --border: #18141a;
  --card: #ffffff;
  --exact: #0f7b4c;
  --partial: #b45309;
  --static: #6b21a8;
}
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--fg); line-height: 1.55; }
.topbar { display: flex; justify-content: space-between; align-items: center; padding: 1rem 2rem; border-bottom: 2px solid var(--border); background: #fff; }
.topbar a { color: var(--fg); text-decoration: none; font-weight: 600; margin-left: 1.25rem; }
.topbar .brand { margin-left: 0; font-size: 1.15rem; }
.container { max-width: 1120px; margin: 0 auto; padding: 2rem; }
.eyebrow { font-size: 0.78rem; font-weight: 800; letter-spacing: 0.08em; color: var(--muted); margin-bottom: 0.25rem; }
.lead { font-size: 1.1rem; color: var(--muted); max-width: 72ch; }
.grid-two { display: grid; grid-template-columns: 1fr 340px; gap: 2.5rem; align-items: start; }
@media (max-width: 860px) { .grid-two { grid-template-columns: 1fr; } }
.nutrition-label { border: 3px solid #111; background: #fff; padding: 1rem; box-shadow: 5px 5px 0 #111; }
.nl-title { font-size: 1.75rem; font-weight: 900; letter-spacing: -0.02em; line-height: 1.05; }
.nl-id { margin-top: 0.35rem; font-size: 0.95rem; }
.nl-sub { font-size: 0.8rem; color: var(--muted); margin-top: 0.2rem; }
.nl-thick { border: 0; border-top: 8px solid #111; margin: 0.65rem 0; }
.nl-thin { border: 0; border-top: 2px solid #111; margin: 0.65rem 0; }
.nl-row { display: flex; justify-content: space-between; padding: 0.35rem 0; border-bottom: 1px solid #ddd; font-size: 0.92rem; }
.nl-block { margin-top: 0.65rem; font-size: 0.86rem; }
.nl-block ul { margin: 0.3rem 0 0; padding-left: 1.1rem; }
.conf-exact { color: var(--exact); }
.conf-partial { color: var(--partial); }
.conf-static { color: var(--static); }
.cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 1.25rem; margin-bottom: 2.5rem; }
.card { display: block; padding: 1.25rem; border: 2px solid #111; background: var(--card); color: inherit; text-decoration: none; box-shadow: 3px 3px 0 #111; }
.card-kicker { font-size: 0.78rem; font-weight: 700; color: var(--muted); text-transform: uppercase; }
.search-box { width: 100%; padding: 0.75rem 1rem; border: 2px solid #111; font-size: 1rem; margin-bottom: 1rem; }
table { width: 100%; border-collapse: collapse; background: #fff; border: 2px solid #111; }
th, td { text-align: left; padding: 0.65rem 0.85rem; border-bottom: 1px solid #e5e1e8; font-size: 0.92rem; }
th { background: #f5f1e8; font-weight: 800; }
pre { background: #19151c; color: #f8f6fa; padding: 1rem; overflow-x: auto; border-radius: 4px; font-size: 0.86rem; }
.pill, .badge { display: inline-block; padding: 0.15rem 0.5rem; border: 1px solid #111; font-size: 0.76rem; font-weight: 700; text-decoration: none; color: #111; background: #f5f1e8; border-radius: 3px; }
`
}
