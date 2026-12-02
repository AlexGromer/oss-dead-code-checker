package core_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"codegraph.local/oss/pkg/codegraph/core"
	"codegraph.local/oss/pkg/codegraph/dcv1"
	"codegraph.local/oss/pkg/codegraph/ossmcp"
	"codegraph.local/oss/pkg/codegraph/polyroots"
	"codegraph.local/oss/pkg/codegraph/store"
)

func TestOSSCapabilityGateRefusesPaidBits(t *testing.T) {
	gate := core.NewCommunityGate(core.DLPLocalRedacted)
	if gate.ActiveTier() != core.TierCommunity {
		t.Fatalf("got tier %q, want COMMUNITY", gate.ActiveTier())
	}
	if gate.ScrubMode() != core.DLPLocalRedacted {
		t.Fatalf("got scrub mode %q, want LOCAL_REDACTED", gate.ScrubMode())
	}

	allowedLo := map[uint]bool{
		core.EngineBitDeadcodeV2: true,
		1:                        true,
		2:                        true,
		3:                        true,
		58:                       true,
	}
	for b := uint(0); b < 64; b++ {
		got := gate.IsEngineEnabled(b)
		want := allowedLo[b]
		if got != want {
			t.Fatalf("Lo bit %d: got %v, want %v", b, got, want)
		}
	}
	for b := uint(0); b < 64; b++ {
		if gate.IsHiFeatureEnabled(b) {
			t.Fatalf("Hi bit %d must be refused by OSS gate", b)
		}
	}
}

func TestOSSCoreLatticeCanonicalAndParallelFor(t *testing.T) {
	if core.MeetV3(core.VerdictProved, core.VerdictUnknownBounded) != core.VerdictUnknownBounded {
		t.Fatal("MeetV3(PROVED, UNKNOWN_BOUNDED) failed")
	}
	if core.MeetV3(core.VerdictUnknownBounded, core.VerdictRefutedWithWitness) != core.VerdictRefutedWithWitness {
		t.Fatal("MeetV3(UNKNOWN_BOUNDED, REFUTED) failed")
	}

	if got, ov := core.SatAddI64(1<<62, 1<<62); !ov || got != (1<<63-1) {
		t.Fatalf("SatAddI64 overflow mismatch: got=%d ov=%v", got, ov)
	}

	negZero := -0.0
	b, err := core.CanonicalJSON(map[string]float64{"z": negZero})
	if err != nil {
		t.Fatalf("CanonicalJSON failed: %v", err)
	}
	if strings.Contains(string(b), "-0") {
		t.Fatalf("CanonicalJSON emitted negative zero: %s", string(b))
	}

	var sum atomic.Int64
	core.ParallelFor(128, 4, func(idx int) {
		sum.Add(int64(idx))
	})
	if sum.Load() != 128*127/2 {
		t.Fatalf("ParallelFor sum=%d, want %d", sum.Load(), 128*127/2)
	}
}

func TestOSSDCV1AndStoreReadOnly(t *testing.T) {
	cols := dcv1.DCV1ExtV10{
		NNosqlHazardMask:   []uint16{0x0001, 0x0004},
		NInmemFiberMask:    []uint16{0x0000, 0x0003},
		NBrokerEosMask:     []uint16{0x0000, 0x0002},
		NCapvmTardosCohort: []uint16{0, 42},
	}
	dec, err := dcv1.EncodeDecodeDCV1ExtV10RoundTrip(cols)
	if err != nil {
		t.Fatalf("EncodeDecodeDCV1ExtV10RoundTrip failed: %v", err)
	}
	if len(dec.NNosqlHazardMask) != 2 || dec.NInmemFiberMask[1] != 0x0003 || dec.NBrokerEosMask[1] != 0x0002 || dec.NCapvmTardosCohort[1] != 42 {
		t.Fatalf("DCV1ExtV10 round-trip mismatch: %+v", dec)
	}
	if _, err := dcv1.EncodeDCV1ExtV10Binary(dcv1.DCV1ExtV10{NNosqlHazardMask: []uint16{0x0100}}); err == nil {
		t.Fatal("expected upper byte 0xFF00 violation on col 98 to fail closed")
	}

	if core.AllowedEngineHiMask != 0x03FF || core.DefaultProMaskHi() != 0x03F4 || core.DefaultEnterpriseMaskHi() != 0x03FF {
		t.Fatalf("unexpected v10 Hi masks: allowed=0x%x pro=0x%x ent=0x%x", core.AllowedEngineHiMask, core.DefaultProMaskHi(), core.DefaultEnterpriseMaskHi())
	}
	if err := core.ValidateTierEngineMasksV10(core.TierPro, core.DefaultProMaskLo(), core.ProAllowedEngineHiMask); err != nil {
		t.Fatalf("valid PRO v10 mask rejected: %v", err)
	}
	if err := core.ValidateLLMBridgeRoute(core.ModeBYOKCloud, core.DLPLocalRedacted); err == nil {
		t.Fatal("LOCAL_REDACTED must reject BYOK_CLOUD in core.ValidateLLMBridgeRoute")
	}

	tier, ok := store.ResolveStoreTier(store.StoreV2SchemaVersion, "10", true, false)
	if !ok || tier != 10 {
		t.Fatalf("ResolveStoreTier got (%d, %v), want (10, true)", tier, ok)
	}
	idx, ok := store.StoreNodeKeyIntegrity([]store.V10GraphNodeRef{
		{ID: 0, Key: "go:main.go#main"},
		{ID: 1, Key: "go:pkg.go#helper"},
	}, []string{"go:pkg.go#helper"})
	if !ok || idx["go:pkg.go#helper"] != 1 {
		t.Fatalf("StoreNodeKeyIntegrity failed: (%+v, %v)", idx, ok)
	}
}

func TestOSSPolyrootsEliminatesFalsePositives(t *testing.T) {
	dir := t.TempDir()
	goSrc := `package svc
type OrderConsumer struct{}
func (OrderConsumer) Setup(s any) error { return nil }
func (OrderConsumer) Cleanup(s any) error { return nil }
func (OrderConsumer) ConsumeClaim(s any, c any) error { return nil }
func consumeRedis(client any) { _ = client }
`
	luaSrc := `box.schema.func.create('reconcile_ledger', {if_not_exists = true})
redis.register_function('rate_limit_check', function(keys, args) return 1 end)
`
	javaSrc := `@KafkaListener(topics = "orders.v1")
public void handleOrderEvent(String msg) {}
`
	if err := os.WriteFile(filepath.Join(dir, "consumer.go"), []byte(goSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "procs.lua"), []byte(luaSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Listener.java"), []byte(javaSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	roots, err := polyroots.ExtractPolyglotEntryRoots(dir)
	if err != nil {
		t.Fatalf("ExtractPolyglotEntryRoots failed: %v", err)
	}
	found := make(map[string]bool)
	for _, r := range roots {
		found[r.SymbolID] = true
	}
	for _, want := range []string{"OrderConsumer.ConsumeClaim", "reconcile_ledger", "rate_limit_check", "handleOrderEvent"} {
		if !found[want] {
			t.Fatalf("missing polyglot root %q in %+v", want, roots)
		}
	}
}

func TestOSSMCPLists8ToolsAndServesPack(t *testing.T) {
	dir := t.TempDir()
	packPath := filepath.Join(dir, "graph.json.gz")
	pack := map[string]any{
		"head": map[string]any{
			"v":       1,
			"strings": []string{"main", "handleOrder"},
			"files":   []string{"cmd/main.go", "internal/order.go"},
			"langs":   []string{"go"},
			"tables": map[string]any{
				"verdicts":   []string{"PROVED", "UNKNOWN_BOUNDED", "REFUTED_WITH_WITNESS"},
				"kinds":      []string{"func", "main"},
				"edge_kinds": []string{"call"},
				"tiers":      []string{"direct"},
				"trusts":     []string{"high"},
				"vis":        []string{"pub"},
			},
			"meta": map[string]any{
				"repo":      "demo",
				"head":      "abcdef1234567890",
				"stamp_utc": "2026-12-01 12:00",
				"scope":     "branch",
			},
		},
		"cols": map[string]any{
			"n_name": []int{0, 1},
			"n_file": []int{0, 1},
			"n_vd":   []int{0, 0},
			"e_src":  []int{0},
			"e_dst":  []int{1},
			"e_kd":   []int{0},
			"r_node": []int{0},
			"r_kind": []int{1},
		},
	}
	raw, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(packPath, gzBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	srv := ossmcp.NewServer(core.NewCommunityGate(core.DLPLocalOpen), packPath, "abcdef1234567890", &logBuf)

	for _, proto := range []string{ossmcp.ProtocolV2025, ossmcp.ProtocolV2026} {
		initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + proto + `"}}`
		resp, ok := srv.HandleLine([]byte(initReq))
		if !ok || resp.Error != nil {
			t.Fatalf("initialize(%s) failed: %+v", proto, resp)
		}
		resMap := resp.Result.(map[string]any)
		if resMap["protocolVersion"] != proto {
			t.Fatalf("got protocolVersion %v, want %s", resMap["protocolVersion"], proto)
		}
	}

	listResp, ok := srv.HandleLine([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	if !ok || listResp.Error != nil {
		t.Fatalf("tools/list failed: %+v", listResp)
	}
	tools := listResp.Result.(map[string]any)["tools"].([]ossmcp.ToolDef)
	if len(tools) != 8 {
		t.Fatalf("got %d OSS MCP tools, want 8", len(tools))
	}

	callResp, ok := srv.HandleLine([]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"repo_map","arguments":{"budget":1500}}}`))
	if !ok || callResp.Error != nil {
		t.Fatalf("tools/call repo_map failed: %+v", callResp)
	}
	resObj := callResp.Result.(map[string]any)
	content := resObj["content"].([]map[string]any)
	text := content[0]["text"].(string)
	if !strings.Contains(text, "HEAD matches") || !strings.Contains(text, "internal/order.go") {
		t.Fatalf("unexpected repo_map output: %s", text)
	}

	// Graph traversal checks: why_alive traces root->handleOrder, callers of handleOrder returns main, callees of main returns handleOrder.
	for _, tc := range []struct {
		req  string
		want string
	}{
		{`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"callers","arguments":{"symbol":"handleOrder"}}}`, "main --(call)--> handleOrder"},
		{`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"callees","arguments":{"symbol":"main"}}}`, "main --(call)--> handleOrder"},
		{`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"why_alive","arguments":{"symbol":"handleOrder"}}}`, "root[main] main --(call)--> handleOrder"},
		{`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"neighbourhood","arguments":{"symbol":"main","depth":1}}}`, "edge[d=1]: main --(call)--> handleOrder"},
	} {
		r, ok := srv.HandleLine([]byte(tc.req))
		if !ok || r.Error != nil {
			t.Fatalf("graph traversal RPC failed: %+v", r)
		}
		ro := r.Result.(map[string]any)
		txt := ro["content"].([]map[string]any)[0]["text"].(string)
		if !strings.Contains(txt, tc.want) {
			t.Fatalf("expected %q in traversal response, got:\n%s", tc.want, txt)
		}
	}
}

type ossBitZeroOnlyGate struct {
	dlp core.DLPMode
}

func (g ossBitZeroOnlyGate) ActiveTier() core.LicenseTier   { return core.TierCommunity }
func (g ossBitZeroOnlyGate) IsEngineEnabled(bit uint) bool  { return bit == core.EngineBitDeadcodeV2 }
func (g ossBitZeroOnlyGate) IsHiFeatureEnabled(_ uint) bool { return false }
func (g ossBitZeroOnlyGate) ScrubMode() core.DLPMode        { return g.dlp }

func TestOSSCodexRemediations_DLPFailClosedBitmasksPEMAndHeaderBudget(t *testing.T) {
	if core.NewCommunityGate(core.DLPMode("UNKNOWN")).ScrubMode() != core.DLPLocalRedacted {
		t.Fatal("DLP-03: invalid DLPMode must fail safe to DLPLocalRedacted")
	}
	if (core.CommunityGate{DLP: core.DLPMode("BAD")}).ScrubMode() != core.DLPLocalRedacted {
		t.Fatal("DLP-03: zero/invalid CommunityGate ScrubMode must return DLPLocalRedacted")
	}

	dir := t.TempDir()
	packPath := filepath.Join(dir, "pem_graph.json.gz")
	pemLines := []string{
		"safe_fn",
		"-----BEGIN " + "RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEASecretPEMBodyLine1234",
		"-----END " + "RSA PRIVATE KEY-----",
	}
	pack := map[string]any{
		"head": map[string]any{
			"v":       1,
			"strings": pemLines,
			"files":   []string{strings.Repeat("longpath/", 120) + "secret.go"},
			"langs":   []string{"go"},
			"tables": map[string]any{
				"verdicts":   []string{"PROVED", "UNKNOWN_BOUNDED", "REFUTED_WITH_WITNESS"},
				"kinds":      []string{"func", "main"},
				"edge_kinds": []string{"call"},
			},
			"meta": map[string]any{
				"repo": strings.Repeat("bank-repo-password=topsecret-", 40),
				"head": "deadbeef",
			},
		},
		"cols": map[string]any{
			"n_name": []int{0, 1, 2, 3},
			"n_file": []int{0, 0, 0, 0},
			"n_vd":   []int{0, 0, 0, 0},
			"e_src":  []int{0, 1, 2},
			"e_dst":  []int{1, 2, 3},
			"e_kd":   []int{0, 0, 0},
			"r_node": []int{0},
			"r_kind": []int{1},
		},
	}
	raw, _ := json.Marshal(pack)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	if err := os.WriteFile(packPath, gz.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	// MCP-01: dead_in requires bit 58 in addition to bit 0.
	var logBuf bytes.Buffer
	limitedSrv := ossmcp.NewServer(ossBitZeroOnlyGate{dlp: core.DLPLocalRestricted}, packPath, "otherhead", &logBuf)
	respDenied, _ := limitedSrv.HandleLine([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dead_in","arguments":{"path_or_module":"secret.go"}}}`))
	if !respDenied.Result.(map[string]any)["isError"].(bool) {
		t.Fatalf("MCP-01: dead_in must reject gate missing bit 58, got %+v", respDenied)
	}

	// DLP-02: multiline PEM body split across multiple graph nodes + header secrets must be redacted AND clamped to budget=200.
	fullSrv := ossmcp.NewServer(core.NewCommunityGate(core.DLPLocalRestricted), packPath, "otherhead", &logBuf)
	respPEM, _ := fullSrv.HandleLine([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"neighbourhood","arguments":{"symbol":"safe_fn","depth":4,"budget":200}}}`))
	txt := respPEM.Result.(map[string]any)["content"].([]map[string]any)[0]["text"].(string)
	if strings.Contains(txt, "MIIEowIBAAKCAQEASecretPEMBodyLine1234") || strings.Contains(txt, "topsecret") {
		t.Fatalf("DLP-02: multiline PEM or header secret leaked under DLPLocalRestricted:\n%s", txt)
	}
	if (len(txt)+3)/4 > ossmcp.BudgetMin {
		t.Fatalf("budget exceeded: est_tokens=%d > %d", (len(txt)+3)/4, ossmcp.BudgetMin)
	}
}
