package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/popcornsecurity/popcorn/internal/app"
	"github.com/popcornsecurity/popcorn/internal/mcp"
	"github.com/popcornsecurity/popcorn/skills"
)

func TestMCPServerGuidedWorkflowAndFraming(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "popcorn.yaml")

	if _, err := app.InitWorkspace(ctx, app.InitOptions{
		ConfigPath:    cfgPath,
		Demo:          true,
		EmbeddedSkill: skills.PopcornSkillMarkdown,
	}); err != nil {
		t.Fatalf("InitWorkspace: %v", err)
	}

	srv := &mcp.Server{
		ConfigPath:    cfgPath,
		EmbeddedSkill: skills.PopcornSkillMarkdown,
	}

	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"prompts/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"popcorn"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"popcorn_status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"popcorn_configure","arguments":{"safety_confirmed":true,"packs":["day-1-quick-wins"]}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"popcorn_inspect_hits","arguments":{"kernel":"aws/block-default-vpc-creation"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"popcorn_draft_waiver","arguments":{"kernel":"aws/block-default-vpc-creation","principals":["arn:aws:iam::111122223333:role/network-ci"],"owner":"net@acme.com","ticket":"SEC-11"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"popcorn_preview_receipt","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"popcorn_compile","arguments":{"with_alerting":true}}}`,
	}

	var out bytes.Buffer
	if err := srv.Serve(ctx, strings.NewReader(strings.Join(requests, "\n")+"\n"), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 10 { // 11 messages minus 1 notification
		t.Fatalf("expected 10 JSON-RPC responses, got %d:\n%s", len(lines), out.String())
	}

	for i, line := range lines {
		var resp map[string]any
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("response %d invalid JSON: %v", i+1, err)
		}
		if resp["error"] != nil {
			t.Fatalf("response %d returned RPC error: %v", i+1, resp["error"])
		}
		if resMap, ok := resp["result"].(map[string]any); ok {
			if isErr, _ := resMap["isError"].(bool); isErr {
				t.Fatalf("response %d returned tool error: %s", i+1, line)
			}
		}
	}

	// Verify Content-Length LSP framing works too
	body := `{"jsonrpc":"2.0","id":99,"method":"ping"}`
	framedReq := fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body)
	var framedOut bytes.Buffer
	if err := srv.Serve(ctx, strings.NewReader(framedReq), &framedOut); err != nil {
		t.Fatalf("Serve framed failed: %v", err)
	}
	if !strings.HasPrefix(framedOut.String(), "Content-Length:") {
		t.Fatalf("expected Content-Length framed response, got: %s", framedOut.String())
	}
}

func TestMCPServerBootstrapsWithoutConfig(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "popcorn.yaml")

	srv := &mcp.Server{
		ConfigPath:    cfgPath,
		EmbeddedSkill: skills.PopcornSkillMarkdown,
	}

	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"popcorn_list_kernels","arguments":{"pack":"aws-top-25"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"popcorn_get_kernel","arguments":{"id":"aws/block-default-vpc-creation"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"popcorn"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"popcorn_init","arguments":{"demo":true,"install_skill":true}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"popcorn_status","arguments":{}}}`,
	}

	var out bytes.Buffer
	if err := srv.Serve(ctx, strings.NewReader(strings.Join(requests, "\n")+"\n"), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != len(requests) {
		t.Fatalf("expected %d responses, got %d:\n%s", len(requests), len(lines), out.String())
	}
	for i, line := range lines {
		var resp map[string]any
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("response %d invalid JSON: %v", i+1, err)
		}
		if resp["error"] != nil {
			t.Fatalf("response %d returned RPC error: %v", i+1, resp["error"])
		}
		if resMap, ok := resp["result"].(map[string]any); ok {
			if isErr, _ := resMap["isError"].(bool); isErr {
				t.Fatalf("response %d returned tool error: %s", i+1, line)
			}
		}
	}
}

func TestOversizedMCPRequests(t *testing.T) {
	for _, input := range []string{"Content-Length: 16777217\r\n\r\n", strings.Repeat("x", 16777217)} {
		err := (&mcp.Server{}).Serve(context.Background(), strings.NewReader(input), &bytes.Buffer{})
		if err == nil || (!strings.Contains(err.Error(), "Content-Length") && !strings.Contains(err.Error(), "exceeds")) {
			t.Fatalf("expected framing limit, got %v", err)
		}
	}
}
