// Package store defines read-only StoreV2..V10 schema constants, tier resolution,
// and node-key integrity validation with zero SQLite driver dependencies.
package store

import (
	"sort"
	"strconv"
	"strings"
)

// Read-only schema invariants across StoreV2..StoreV10.
const (
	StoreV2SchemaVersion = "1"
	StoreV8Tables        = 51
	StoreV8Indexes       = 77
	StoreV9Tables        = 55
	StoreV9Indexes       = 85
	StoreV9SchemaVersion = "9"
	StoreV9ExtVer        = "ci@9.0"

	StoreV10Tables        = 59
	StoreV10Indexes       = 93
	StoreV10SchemaVersion = "10"
	StoreV10ExtVer        = "ci@10.0"

	StoreJournalMode = "TRUNCATE"
	StoreDirPerm     = 0o700
	StoreFilePerm    = 0o600
)

// V10GraphNodeRef models a Store node row with positional ID and canonical node key.
type V10GraphNodeRef struct {
	ID  int
	Key string
}

// ResolveStoreTier resolves the active Store tier in {2..10} inside a deferred transaction.
// Invalid base schema versions or digest mismatches fail closed to tier 2 with ok=false.
// Transient busy/rollback states degrade cleanly to tier 2 with ok=true.
func ResolveStoreTier(schemaVer, ciVerStr string, digestMatch, busyOrRollback bool) (int, bool) {
	if schemaVer != StoreV2SchemaVersion || !digestMatch {
		return 2, false
	}
	if busyOrRollback {
		return 2, true
	}
	trimmed := strings.TrimSpace(ciVerStr)
	if trimmed == "" {
		return 2, true
	}
	ver, err := strconv.ParseUint(trimmed, 10, 64)
	if err != nil {
		return 2, false
	}
	if ver >= 10 {
		return 10, true
	}
	if ver >= 2 {
		return int(ver), true
	}
	return 2, true
}

// StoreNodeKeyIntegrity verifies positional ID uniqueness, non-empty keys,
// and zero orphan node_key references in v10 extension rows.
func StoreNodeKeyIntegrity(nodes []V10GraphNodeRef, extKeys []string) (map[string]int, bool) {
	byKey := make(map[string]int, len(nodes))
	seenIDs := make(map[int]struct{}, len(nodes))
	sortedNodes := append([]V10GraphNodeRef(nil), nodes...)
	sort.Slice(sortedNodes, func(i, j int) bool {
		if sortedNodes[i].Key != sortedNodes[j].Key {
			return sortedNodes[i].Key < sortedNodes[j].Key
		}
		return sortedNodes[i].ID < sortedNodes[j].ID
	})
	for _, n := range sortedNodes {
		if n.Key == "" || n.ID < 0 {
			return nil, false
		}
		if _, dupID := seenIDs[n.ID]; dupID {
			return nil, false
		}
		if _, dupKey := byKey[n.Key]; dupKey {
			return nil, false
		}
		seenIDs[n.ID] = struct{}{}
		byKey[n.Key] = n.ID
	}

	sortedKeys := append([]string(nil), extKeys...)
	sort.Strings(sortedKeys)
	out := make(map[string]int, len(sortedKeys))
	for _, k := range sortedKeys {
		id, ok := byKey[k]
		if !ok {
			return nil, false
		}
		out[k] = id
	}
	return out, true
}
