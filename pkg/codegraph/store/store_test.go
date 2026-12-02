package store_test

import (
	"sync"
	"testing"

	"codegraph.local/oss/pkg/codegraph/store"
)

func TestResolveStoreTierMatrix(t *testing.T) {
	if store.StoreV10Tables != 59 || store.StoreV10Indexes != 93 || store.StoreV10ExtVer != "ci@10.0" {
		t.Fatalf("unexpected StoreV10 constants: tables=%d indexes=%d ver=%s",
			store.StoreV10Tables, store.StoreV10Indexes, store.StoreV10ExtVer)
	}

	cases := []struct {
		name     string
		schema   string
		ciVer    string
		digestOK bool
		busy     bool
		wantTier int
		wantOK   bool
	}{
		{"v10_clean", "1", "10", true, false, 10, true},
		{"v10_future_clamped", "1", "12", true, false, 10, true},
		{"v9_clean", "1", "9", true, false, 9, true},
		{"v2_empty_ext", "1", "", true, false, 2, true},
		{"v1_clamped_to_2", "1", "1", true, false, 2, true},
		{"busy_degrades_to_v2", "1", "10", true, true, 2, true},
		{"bad_schema_fails_closed", "2", "10", true, false, 2, false},
		{"bad_digest_fails_closed", "1", "10", false, false, 2, false},
		{"non_numeric_ci_ver_fails_closed", "1", "ten", true, false, 2, false},
		{"negative_ci_ver_fails_closed", "1", "-1", true, false, 2, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotTier, gotOK := store.ResolveStoreTier(tc.schema, tc.ciVer, tc.digestOK, tc.busy)
			if gotTier != tc.wantTier || gotOK != tc.wantOK {
				t.Fatalf("ResolveStoreTier(%q,%q,%v,%v) = (%d,%v), want (%d,%v)",
					tc.schema, tc.ciVer, tc.digestOK, tc.busy, gotTier, gotOK, tc.wantTier, tc.wantOK)
			}
		})
	}
}

func TestStoreNodeKeyIntegrityAndConcurrency(t *testing.T) {
	nodes := []store.V10GraphNodeRef{
		{ID: 2, Key: "py:app/worker.py#consume"},
		{ID: 0, Key: "go:cmd/main.go#main"},
		{ID: 1, Key: "lua:roles/billing.lua#settle"},
	}

	// Valid subset lookup.
	m, ok := store.StoreNodeKeyIntegrity(nodes, []string{"lua:roles/billing.lua#settle", "go:cmd/main.go#main"})
	if !ok || m["lua:roles/billing.lua#settle"] != 1 || m["go:cmd/main.go#main"] != 0 {
		t.Fatalf("valid StoreNodeKeyIntegrity failed: m=%+v ok=%v", m, ok)
	}

	// Orphan extension key must fail closed.
	if _, ok := store.StoreNodeKeyIntegrity(nodes, []string{"go:missing.go#ghost"}); ok {
		t.Fatal("orphan node_key must fail StoreNodeKeyIntegrity")
	}

	// Duplicate positional ID must fail closed.
	if _, ok := store.StoreNodeKeyIntegrity([]store.V10GraphNodeRef{
		{ID: 0, Key: "a"},
		{ID: 0, Key: "b"},
	}, nil); ok {
		t.Fatal("duplicate node ID must fail StoreNodeKeyIntegrity")
	}

	// Duplicate node key must fail closed.
	if _, ok := store.StoreNodeKeyIntegrity([]store.V10GraphNodeRef{
		{ID: 0, Key: "dup"},
		{ID: 1, Key: "dup"},
	}, nil); ok {
		t.Fatal("duplicate node key must fail StoreNodeKeyIntegrity")
	}

	// Empty key or negative ID must fail closed.
	if _, ok := store.StoreNodeKeyIntegrity([]store.V10GraphNodeRef{{ID: -1, Key: "a"}}, nil); ok {
		t.Fatal("negative ID must fail StoreNodeKeyIntegrity")
	}
	if _, ok := store.StoreNodeKeyIntegrity([]store.V10GraphNodeRef{{ID: 0, Key: ""}}, nil); ok {
		t.Fatal("empty key must fail StoreNodeKeyIntegrity")
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, ok := store.StoreNodeKeyIntegrity(nodes, []string{"py:app/worker.py#consume"})
			if !ok || res["py:app/worker.py#consume"] != 2 {
				t.Errorf("concurrent StoreNodeKeyIntegrity mismatch: %+v %v", res, ok)
			}
		}()
	}
	wg.Wait()
}
