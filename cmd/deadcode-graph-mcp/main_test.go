//go:build !commercial

package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"codegraph.local/oss/pkg/codegraph/core"
	"codegraph.local/oss/pkg/codegraph/ossmcp"
)

func TestDeadcodeGraphMCPStdioCLI(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if rc := runMCPMain([]string{"unexpected-positional"}, strings.NewReader(""), &stdout, &stderr); rc != 2 {
		t.Fatalf("expected exit 2 on unexpected positional argument, got %d", rc)
	}

	repo := t.TempDir()
	res, err := core.AnalyzeRepository(context.Background(), repo, core.AnalyzeOptions{Scope: "full"})
	if err != nil {
		t.Fatal(err)
	}
	packPath := filepath.Join(t.TempDir(), "graph.json.gz")
	pack, _ := ossmcp.BuildPackFromAnalysis(res)
	if err := ossmcp.WritePackFileGz(pack, packPath); err != nil {
		t.Fatal(err)
	}

	rpcInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"repo_map","arguments":{"budget":500}}}`,
	}, "\n") + "\n"

	stdout.Reset()
	stderr.Reset()
	rc := runMCPMain([]string{"--graph", packPath, "--head", "working-tree"}, strings.NewReader(rpcInput), &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("runMCPMain failed: rc=%d stderr=%s", rc, stderr.String())
	}
	outLines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(outLines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses, got %d:\n%s", len(outLines), stdout.String())
	}
	if !strings.Contains(outLines[0], `"2025-11-25"`) || !strings.Contains(outLines[1], `"why_alive"`) || !strings.Contains(outLines[2], `HEAD matches`) {
		t.Fatalf("unexpected MCP stdio output:\n%s", stdout.String())
	}
}
