package e2e_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestFullEndToEndBinaries compiles the standalone `popcorn` and `popcorn-hub` binaries
// and exercises the entire user journey across Headless CLI, Interactive Wizard, Stdio MCP Server,
// Waiver Lifecycle, Deterministic Compiler (--check drift detection), and Static Hub generation.
func TestFullEndToEndBinaries(t *testing.T) {
	binDir := t.TempDir()
	popcornBin := filepath.Join(binDir, "popcorn")
	hubBin := filepath.Join(binDir, "popcorn-hub")

	// 1. Build both binaries from source with CGO embedded DuckDB
	buildCmd := exec.Command("go", "build", "-o", popcornBin, "./cmd/popcorn")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/popcorn failed: %v\n%s", err, string(out))
	}
	buildHubCmd := exec.Command("go", "build", "-o", hubBin, "./cmd/popcorn-hub")
	if out, err := buildHubCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/popcorn-hub failed: %v\n%s", err, string(out))
	}

	runCLI := func(dir string, stdin string, args ...string) (string, error) {
		cmd := exec.Command(popcornBin, args...)
		cmd.Dir = dir
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		var combined bytes.Buffer
		cmd.Stdout = &combined
		cmd.Stderr = &combined
		err := cmd.Run()
		return combined.String(), err
	}

	// 2. Verify CLI install-guide contract flags (--version, mcp --help, kernels list --help, kernels test)
	wsHeadless := t.TempDir()
	if out, err := runCLI(wsHeadless, "", "--version"); err != nil || !strings.Contains(out, "popcorn 0.2.2") {
		t.Fatalf("popcorn --version failed: err=%v out=%s", err, out)
	}
	if out, err := runCLI(wsHeadless, "", "mcp", "--help"); err != nil || !strings.Contains(out, "Usage: popcorn mcp") {
		t.Fatalf("popcorn mcp --help failed: err=%v out=%s", err, out)
	}
	if out, err := runCLI(wsHeadless, "", "kernels", "list", "--help"); err != nil || !strings.Contains(out, "Usage: popcorn kernels list") {
		t.Fatalf("popcorn kernels list --help failed: err=%v out=%s", err, out)
	}
	if out, err := runCLI(wsHeadless, "", "kernels", "test"); err != nil || !strings.Contains(out, "All 29 Kernels verified") {
		t.Fatalf("popcorn kernels test failed: err=%v out=%s", err, out)
	}
	if out, err := runCLI(wsHeadless, "", "kernels", "show", "aws/enforce-ec2-imdsv2"); err != nil || !strings.Contains(out, "155 bytes") {
		t.Fatalf("popcorn kernels show failed: err=%v out=%s", err, out)
	}
	if out, err := runCLI(wsHeadless, "", "skill", "print"); err != nil || !strings.Contains(out, "popcorn_open_repo") || !strings.Contains(out, "popcorn_prepare_change") || !strings.Contains(out, "popcorn_check_change") {
		t.Fatalf("popcorn skill print failed: err=%v out=%s", err, out)
	}
	if out, err := runCLI(wsHeadless, "", "skill", "install", "--dir", wsHeadless); err != nil || !strings.Contains(out, ".claude/skills/popcorn/SKILL.md") {
		t.Fatalf("popcorn skill install failed: err=%v out=%s", err, out)
	}

	// 3. Headless CLI E2E: init --demo -> dry-run -> inspect -> waivers add/validate -> dry-run -> compile -> compile --check
	if out, err := runCLI(wsHeadless, "", "init", "--demo", "--install-skill", "--with-github-action"); err != nil {
		t.Fatalf("popcorn init --demo failed: %v\n%s", err, out)
	}
	for _, expectedFile := range []string{
		"popcorn.yaml",
		"demo/cloudtrail_events.json",
		".claude/skills/popcorn/SKILL.md",
		".agents/skills/popcorn/SKILL.md",
		".github/workflows/popcorn-waiver-expiry.yml",
	} {
		if _, err := os.Stat(filepath.Join(wsHeadless, expectedFile)); err != nil {
			t.Fatalf("expected scaffolded file %s: %v", expectedFile, err)
		}
	}
	if cfgOut, err := runCLI(wsHeadless, "", "configure", "--safety-confirmed", "--packs", "day-1-quick-wins", "--json"); err != nil || !strings.Contains(cfgOut, `"checkpoint": "4_resolve_hits"`) {
		t.Fatalf("popcorn configure failed: err=%v out=%s", err, cfgOut)
	}

	// Verify exact synthetic demo baseline + telemetry honesty (Exact vs Partial vs Static)
	dryOut, err := runCLI(wsHeadless, "", "dry-run",
		"aws/block-default-vpc-creation",
		"aws/block-leave-organization",
		"aws/enforce-ec2-imdsv2",
		"aws/sqs-enforce-tls",
		"--json",
	)
	if err != nil {
		t.Fatalf("popcorn dry-run failed: %v\n%s", err, dryOut)
	}
	var dryReport struct {
		Results []struct {
			KernelID     string `json:"kernel_id"`
			Confidence   string `json:"confidence"`
			UnwaivedHits int    `json:"unwaived_hits"`
			Verdict      string `json:"verdict"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(dryOut), &dryReport); err != nil {
		t.Fatalf("parse dry-run JSON: %v\n%s", err, dryOut)
	}
	if len(dryReport.Results) != 4 {
		t.Fatalf("expected 4 dry-run results, got %d", len(dryReport.Results))
	}
	// 1) block-default-vpc-creation: Exact, 1 hit -> IMPACTED
	if dryReport.Results[0].UnwaivedHits != 1 || dryReport.Results[0].Verdict != "IMPACTED" {
		t.Fatalf("expected block-default-vpc-creation IMPACTED with 1 hit, got %+v", dryReport.Results[0])
	}
	// 2) block-leave-organization: Exact, 0 hits -> NO_IMPACT_OBSERVED
	if dryReport.Results[1].UnwaivedHits != 0 || dryReport.Results[1].Verdict != "NO_IMPACT_OBSERVED" {
		t.Fatalf("expected block-leave-organization NO_IMPACT_OBSERVED with 0 hits, got %+v", dryReport.Results[1])
	}
	// 3) enforce-ec2-imdsv2: Partial, 0 hits -> NEEDS_REVIEW
	if dryReport.Results[2].UnwaivedHits != 0 || dryReport.Results[2].Verdict != "NEEDS_REVIEW" {
		t.Fatalf("Partial 0-hit kernel must be NEEDS_REVIEW, got %+v", dryReport.Results[2])
	}
	// 4) sqs-enforce-tls: Static -> MANUAL_REVIEW
	if dryReport.Results[3].Verdict != "MANUAL_REVIEW" {
		t.Fatalf("Static kernel must be MANUAL_REVIEW, got %+v", dryReport.Results[3])
	}

	// Drill-down inspect
	inspOut, err := runCLI(wsHeadless, "", "inspect", "aws/block-default-vpc-creation")
	if err != nil || !strings.Contains(inspOut, "arn:aws:iam::111122223333:role/network-ci") {
		t.Fatalf("popcorn inspect failed: err=%v out=%s", err, inspOut)
	}

	// Add waiver via CLI and validate --strict
	if out, err := runCLI(wsHeadless, "", "waivers", "add",
		"--kernel", "aws/block-default-vpc-creation",
		"--principal", "arn:aws:iam::111122223333:role/network-ci",
		"--owner", "neteng@acme.com",
		"--ticket", "SEC-2048",
		"--target", "sandbox",
	); err != nil {
		t.Fatalf("popcorn waivers add failed: %v\n%s", err, out)
	}
	if out, err := runCLI(wsHeadless, "", "waivers", "validate", "--strict"); err != nil {
		t.Fatalf("popcorn waivers validate --strict failed: %v\n%s", err, out)
	}

	// 4. Interactive Wizard Subprocess E2E (`popcorn guide`) in a fresh workspace
	wsWizard := t.TempDir()
	wizardStdin := strings.Join([]string{
		"1",               // Initialize synthetic demo
		"Y",               // Confirm break-glass roles
		"1",               // Choose day-1-quick-wins
		"1",               // Grant 30-day waiver for network-ci
		"neteng@acme.com", // Waiver owner
		"SEC-3000",        // Ticket ID
		"Y",               // Confirm Pre-Flight Safety Receipt & write Terraform
	}, "\n") + "\n"
	wizOut, err := runCLI(wsWizard, wizardStdin, "guide")
	if err != nil {
		t.Fatalf("popcorn guide subprocess failed: %v\n%s", err, wizOut)
	}
	if !strings.Contains(wizOut, "POPCORN PRE-FLIGHT SAFETY RECEIPT") {
		t.Fatalf("expected Pre-Flight Safety Receipt in wizard output:\n%s", wizOut)
	}

	// Verify headless CI `popcorn compile --check` passes on wizard-generated output, and detects tampering
	if out, err := runCLI(wsWizard, "", "compile", "--check"); err != nil {
		t.Fatalf("popcorn compile --check failed after wizard: %v\n%s", err, out)
	}
	policiesTF := filepath.Join(wsWizard, "popcorn_guardrails", "policies.tf")
	origTF, err := os.ReadFile(policiesTF)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policiesTF, append(origTF, []byte("\n# tampered\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(wsWizard, "", "compile", "--check"); err == nil {
		t.Fatalf("expected popcorn compile --check to fail when policies.tf is modified")
	}
	if err := os.WriteFile(policiesTF, origTF, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI(wsWizard, "", "compile", "--check"); err != nil {
		t.Fatalf("popcorn compile --check should succeed after restoring policies.tf: %v\n%s", err, out)
	}

	// 5. Stdio MCP Server Subprocess E2E (`popcorn mcp`) compiling ALL 29 Kernels (aws-top-25 + aws-rcp-preview) + Alerting
	wsMCP := t.TempDir()
	mcpCmd := exec.Command(popcornBin, "mcp")
	mcpCmd.Dir = binDir // Independent of the selected infrastructure checkout.
	stdinPipe, err := mcpCmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutPipe, err := mcpCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := mcpCmd.Start(); err != nil {
		t.Fatalf("start popcorn mcp failed: %v", err)
	}
	defer func() {
		_ = stdinPipe.Close()
		_ = mcpCmd.Wait()
	}()

	mcpReader := bufio.NewReader(stdoutPipe)
	sendRPC := func(payload string) map[string]any {
		if _, err := stdinPipe.Write([]byte(payload + "\n")); err != nil {
			t.Fatalf("write MCP request: %v", err)
		}
		line, err := mcpReader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read MCP response: %v", err)
		}
		var resp map[string]any
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("unmarshal MCP response %q: %v", string(line), err)
		}
		if resp["error"] != nil {
			t.Fatalf("MCP RPC error for %s: %v", payload, resp["error"])
		}
		return resp
	}

	sendRPC(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`)
	promptResp := sendRPC(`{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"popcorn"}}`)
	promptJSON, _ := json.Marshal(promptResp)
	if !strings.Contains(string(promptJSON), "popcorn_assess") {
		t.Fatalf("expected conversational assessment in MCP prompt, got: %s", string(promptJSON))
	}
	id := 2
	tool := func(name string, args map[string]any) map[string]any {
		t.Helper()
		id++
		request, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
		if err != nil {
			t.Fatal(err)
		}
		resp := sendRPC(string(request))["result"].(map[string]any)
		text := resp["content"].([]any)[0].(map[string]any)["text"].(string)
		if resp["isError"] == true {
			t.Fatalf("%s: %s", name, text)
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(text), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	tool("popcorn_open_repo", map[string]any{"path": wsMCP})
	tool("popcorn_init", map[string]any{"demo": true})
	tool("popcorn_configure", map[string]any{"safety_confirmed": true, "packs": []string{"aws-top-25", "aws-rcp-preview"}})
	tool("popcorn_draft_waiver", map[string]any{"kernel": "aws/block-default-vpc-creation", "principals": []string{"arn:aws:iam::111122223333:role/network-ci"}, "owner": "sec@acme.com", "ticket": "SEC-900"})
	status := tool("popcorn_status", map[string]any{})
	// Simulate explicit user decisions for the synthetic partial and static rules.
	for i := 0; status["next_conflict_card"] != nil; i++ {
		if i >= 29 {
			t.Fatal("review did not advance")
		}
		card := status["next_conflict_card"].(map[string]any)
		status = tool("popcorn_configure", map[string]any{"resolve_kernel": card["kernel_id"], "resolve_action": "accept"})
	}
	opts := map[string]any{"terraform_root": ".", "with_alerting": true}
	proposal := tool("popcorn_prepare_change", opts)
	for name, content := range proposal["files"].(map[string]any) {
		if !filepath.IsLocal(name) {
			t.Fatal(name)
		}
		path := filepath.Join(wsMCP, name)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("unexpected write to %s", name)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content.(string)), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if checked := tool("popcorn_check_change", opts); checked["status"] != "FILES_MATCH" || checked["deployment"] != "UNKNOWN" {
		t.Fatal(checked)
	}
	if verified := tool("popcorn_verify", map[string]any{}); verified["deployment"] != "UNKNOWN" {
		t.Fatal(verified)
	}
	_ = stdinPipe.Close()
	if err := mcpCmd.Wait(); err != nil {
		t.Fatalf("popcorn mcp exited with error: %v", err)
	}

	// Verify all 29 Kernels + EventBridge alerting compiled cleanly and pass `popcorn compile --with-alerting --check`
	if out, err := runCLI(wsMCP, "", "compile", "--with-alerting", "--check", "--out", "modules/popcorn_sandbox"); err != nil {
		t.Fatalf("compile --with-alerting --check failed on 29-Kernel MCP bundle: %v\n%s", err, out)
	}
	for _, tfFile := range []string{
		"versions.tf",
		"policies.tf",
		"attachments.tf",
		"alerting.tf",
		"popcorn.lock.json",
		"policies/popcorn-sandbox-scp-1.json",
		"policies/popcorn-sandbox-scp-2.json",
		"policies/popcorn-sandbox-rcp-1.json",
	} {
		if _, err := os.Stat(filepath.Join(wsMCP, "modules/popcorn_sandbox", tfFile)); err != nil {
			t.Fatalf("expected generated 29-Kernel artifact %s: %v", tfFile, err)
		}
	}

	// 6. Static Kernel Hub Subprocess E2E (`popcorn-hub`)
	hubOutDir := filepath.Join(t.TempDir(), "static-hub")
	hubRun := exec.Command(hubBin, "-out", hubOutDir, "-base-url", "https://www.popcornsecurity.org/kernels")
	if out, err := hubRun.CombinedOutput(); err != nil {
		t.Fatalf("popcorn-hub execution failed: %v\n%s", err, string(out))
	}
	for _, expectedHubFile := range []string{
		"index.html",
		"search-index.json",
		"sitemap.xml",
		"llms.txt",
		"contribute/index.html",
		"contribute/README.md",
		"packs/aws-top-25/index.html",
		"packs/aws-top-25/aws-top-25.yaml",
		"packs/day-1-quick-wins/index.html",
		"aws/enforce-ec2-imdsv2/index.html",
		"aws/enforce-ec2-imdsv2/SKILL.md",
		"aws/sqs-enforce-tls/index.html",
		"aws/sqs-enforce-tls/SKILL.md",
	} {
		if _, err := os.Stat(filepath.Join(hubOutDir, expectedHubFile)); err != nil {
			t.Fatalf("expected Hub artifact %s: %v", expectedHubFile, err)
		}
	}
}
