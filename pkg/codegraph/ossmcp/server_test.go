package ossmcp_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"codegraph.local/oss/pkg/codegraph/core"
	"codegraph.local/oss/pkg/codegraph/ossmcp"
)

func TestOSSMCPAll8ToolsOverRealAnalysisPack(t *testing.T) {
	repoDir := t.TempDir()
	files := map[string]string{
		"cmd/app/main.go": `package main
func main() {
	runPipeline()
}
func runPipeline() {
	// invokes SQL table ledger_entries and Lua settle_tx
	_ = "ledger_entries settle_tx"
}
func deadClusterCaller() {
	deadLeaf()
}
func deadLeaf() {}
`,
		"scripts/settle.lua": `box.schema.func.create('settle_tx', {if_not_exists = true})
local function settle_tx(id)
	return id
end
local function unused_lua_fn()
	return 0
end
`,
		"sql/schema.sql": `CREATE TABLE ledger_entries (id BIGINT);
`,
	}
	for rel, content := range files {
		full := filepath.Join(repoDir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	res, err := core.AnalyzeRepository(context.Background(), repoDir, core.AnalyzeOptions{Scope: "full"})
	if err != nil {
		t.Fatalf("AnalyzeRepository failed: %v", err)
	}

	packPath := filepath.Join(t.TempDir(), "graph.json.gz")
	pack, extCols := ossmcp.BuildPackFromAnalysis(res)
	if len(extCols.NNosqlHazardMask) != len(res.Nodes) {
		t.Fatalf("extCols node count mismatch: %d != %d", len(extCols.NNosqlHazardMask), len(res.Nodes))
	}
	if err := ossmcp.WritePackFileGz(pack, packPath); err != nil {
		t.Fatalf("WritePackFileGz failed: %v", err)
	}

	var stderrBuf bytes.Buffer
	srv := ossmcp.NewServer(core.NewCommunityGate(core.DLPLocalOpen), packPath, "working-tree", &stderrBuf)

	callTool := func(id int, name, argsJSON string) (string, bool) {
		t.Helper()
		req := `{"jsonrpc":"2.0","id":` + string(rune('0'+id)) + `,"method":"tools/call","params":{"name":"` + name + `","arguments":` + argsJSON + `}}`
		resp, ok := srv.HandleLine([]byte(req))
		if !ok || resp.Error != nil {
			t.Fatalf("RPC %s failed: %+v", name, resp)
		}
		rm := resp.Result.(map[string]any)
		txt := rm["content"].([]map[string]any)[0]["text"].(string)
		isErr := rm["isError"].(bool)
		return txt, isErr
	}

	// 1. dead_in
	deadTxt, isErr := callTool(1, "dead_in", `{"path_or_module":"cmd/app/main.go"}`)
	if isErr || !strings.Contains(deadTxt, "deadLeaf") || strings.Contains(deadTxt, "runPipeline") {
		t.Fatalf("dead_in unexpected output (isErr=%v):\n%s", isErr, deadTxt)
	}

	// 2. why_alive (alive shortest path + dead incoming non-root caller)
	aliveTxt, isErr := callTool(2, "why_alive", `{"symbol":"runPipeline"}`)
	if isErr || !strings.Contains(aliveTxt, "alive: root[main] main --(call)--> runPipeline") {
		t.Fatalf("why_alive(runPipeline) unexpected:\n%s", aliveTxt)
	}
	deadChainTxt, isErr := callTool(3, "why_alive", `{"symbol":"deadLeaf"}`)
	if isErr || !strings.Contains(deadChainTxt, "dead/unreachable") || !strings.Contains(deadChainTxt, "deadClusterCaller") {
		t.Fatalf("why_alive(deadLeaf) should cite non-root caller deadClusterCaller:\n%s", deadChainTxt)
	}

	// 3. callers & callees
	callersTxt, isErr := callTool(4, "callers", `{"symbol":"runPipeline","depth":2}`)
	if isErr || !strings.Contains(callersTxt, "main --(call)--> runPipeline") {
		t.Fatalf("callers unexpected:\n%s", callersTxt)
	}
	calleesTxt, isErr := callTool(5, "callees", `{"symbol":"main","depth":2}`)
	if isErr || !strings.Contains(calleesTxt, "runPipeline") {
		t.Fatalf("callees unexpected:\n%s", calleesTxt)
	}

	// 4. entry_points
	epTxt, isErr := callTool(6, "entry_points", `{"kind":"polyglot"}`)
	if isErr || !strings.Contains(epTxt, "settle_tx") {
		t.Fatalf("entry_points(polyglot) missing settle_tx:\n%s", epTxt)
	}

	// 5. cross_language
	xlTxt, isErr := callTool(7, "cross_language", `{}`)
	if isErr || (!strings.Contains(xlTxt, "[go -> sql]") && !strings.Contains(xlTxt, "[go -> lua]")) {
		t.Fatalf("cross_language missing [go -> sql/lua] edges:\n%s", xlTxt)
	}

	// 6. neighbourhood (with hops=2)
	nbTxt, isErr := callTool(8, "neighbourhood", `{"symbol":"runPipeline","hops":2}`)
	if isErr || !strings.Contains(nbTxt, "node[d=0]: runPipeline") {
		t.Fatalf("neighbourhood unexpected:\n%s", nbTxt)
	}

	// 7. repo_map (module aggregation)
	rmTxt, isErr := callTool(9, "repo_map", `{"budget":1500}`)
	if isErr || !strings.Contains(rmTxt, "module: cmd/app") || !strings.Contains(rmTxt, "file: scripts/settle.lua") {
		t.Fatalf("repo_map unexpected:\n%s", rmTxt)
	}

	// ADV-7: "../" path traversal in dead_in / cross_language / neighbourhood MUST be rejected!
	for _, badCall := range []struct{ tool, args string }{
		{"dead_in", `{"path_or_module":"../../etc/passwd"}`},
		{"cross_language", `{"path":"../outside"}`},
		{"neighbourhood", `{"path":"/etc/shadow","hops":1}`},
	} {
		_, gotErr := callTool(1, badCall.tool, badCall.args)
		if !gotErr {
			t.Fatalf("expected path traversal %s(%s) to return isError=true", badCall.tool, badCall.args)
		}
	}

	// Concurrent ServeStdio / HandleLine under -race.
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out bytes.Buffer
			in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}` + "\n" +
				`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"repo_map","arguments":{"budget":400}}}` + "\n")
			if err := srv.ServeStdio(in, &out); err != nil {
				t.Errorf("concurrent ServeStdio failed: %v", err)
			}
		}()
	}
	wg.Wait()
}

func FuzzOSSMCPHandleLine(f *testing.F) {
	dir := os.TempDir()
	packPath := filepath.Join(dir, "fuzz_ossmcp_empty.json.gz")
	pack, _ := ossmcp.BuildPackFromAnalysis(&core.AnalysisResult{RepoName: "fuzz", Scope: "full"})
	_ = ossmcp.WritePackFileGz(pack, packPath)

	var logBuf bytes.Buffer
	srv := ossmcp.NewServer(core.NewCommunityGate(core.DLPLocalRedacted), packPath, "abc12345", &logBuf)

	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dead_in","arguments":{"path_or_module":"../etc"}}}`))
	f.Add([]byte(`not-json`))
	f.Fuzz(func(t *testing.T, line []byte) {
		if len(line) > 64*1024 {
			return
		}
		_, _ = srv.HandleLine(line)
	})
}
