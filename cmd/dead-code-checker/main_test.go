//go:build !commercial

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"codegraph.local/oss/pkg/codegraph/dcv1"
	"codegraph.local/oss/pkg/codegraph/ossmcp"
)

func TestDeadCodeCheckerCLISubcommandsGraphAndDCVA(t *testing.T) {
	var out, errBuf bytes.Buffer
	if rc := runWithIO([]string{"version"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "COMMUNITY") {
		t.Fatalf("version failed: rc=%d out=%q", rc, out.String())
	}

	out.Reset()
	if rc := runWithIO([]string{"defaults"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "[deadcode]") {
		t.Fatalf("defaults failed: rc=%d out=%q", rc, out.String())
	}

	if rc := runWithIO([]string{"unknown-cmd"}, &out, &errBuf); rc != 2 {
		t.Fatalf("expected rc=2 on unknown subcommand, got %d", rc)
	}
	if rc := runWithIO([]string{"check", "--scope", "invalid"}, &out, &errBuf); rc != 2 {
		t.Fatalf("expected rc=2 on invalid scope, got %d", rc)
	}

	repo := t.TempDir()
	srcGo := `package main
type Handler struct{}
func (Handler) Setup(a any) error { return nil }
func (Handler) Cleanup(a any) error { return nil }
func (Handler) ConsumeClaim(a, b any) error {
	liveHelper()
	return nil
}
func liveHelper() {}
func deadOrphanHelper() {}
func main() {}
`
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte(srcGo), 0o600); err != nil {
		t.Fatal(err)
	}

	graphPath := filepath.Join(t.TempDir(), "out_graph.json.gz")
	dcvaPath := filepath.Join(t.TempDir(), "out_ext.dcva")

	out.Reset()
	errBuf.Reset()
	rc := runWithIO([]string{
		"scan", "--scope", "full", "--json",
		"--emit-graph", graphPath,
		"--emit-dcv1", dcvaPath,
		repo,
	}, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("scan failed: rc=%d stderr=%s", rc, errBuf.String())
	}

	var rep scanReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, out.String())
	}
	if len(rep.PolyglotRoots) == 0 {
		t.Fatal("expected Sarama ConsumerGroupHandler polyglot roots")
	}
	foundDead := false
	for _, f := range rep.Findings {
		if f.Symbol == "liveHelper" || strings.Contains(f.Symbol, "ConsumeClaim") {
			t.Fatalf("polyglot handler or live callee falsely reported dead: %+v", f)
		}
		if f.Symbol == "deadOrphanHelper" {
			foundDead = true
		}
	}
	if !foundDead {
		t.Fatalf("expected deadOrphanHelper to be reported, got %+v", rep.Findings)
	}

	// Verify emitted graph.json.gz loads in ossmcp and emitted .dcva decodes cleanly.
	gi, err := ossmcp.LoadPackFile(graphPath, "")
	if err != nil || gi.Nodes == 0 {
		t.Fatalf("LoadPackFile failed: gi=%+v err=%v", gi, err)
	}
	rawDCVA, err := os.ReadFile(dcvaPath)
	if err != nil {
		t.Fatal(err)
	}
	extCols, err := dcv1.DecodeDCV1ExtV10Binary(rawDCVA)
	if err != nil || len(extCols.NNosqlHazardMask) != gi.Nodes {
		t.Fatalf("DecodeDCV1ExtV10Binary mismatch: len=%d want=%d err=%v", len(extCols.NNosqlHazardMask), gi.Nodes, err)
	}

	// Verify `index` subcommand writes default graph.json.gz in target repo.
	out.Reset()
	if rc := runWithIO([]string{"index", repo}, &out, &errBuf); rc != 0 {
		t.Fatalf("index subcommand failed: rc=%d stderr=%s", rc, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(repo, "graph.json.gz")); err != nil {
		t.Fatalf("index did not create graph.json.gz: %v", err)
	}
}
