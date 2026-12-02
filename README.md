# oss-dead-code-checker (`codegraph.local/oss`)

Apache-2.0 100% Pure-Go (`CGO_ENABLED=0`, Go stdlib-only) Community core, CLI, and 8-tool zero-SQLite MCP server for `dead-code-checker` / CodeGraph v10.

## Packages

- `pkg/codegraph/core` — Deterministic three-valued lattice (`V3Verdict`, `MeetV3`), canonical JSON, overflow-safe primitives (`SatAddI64`, `ParallelFor`), 128-bit engine capability masks (`EngineMaskLo`/`EngineMaskHi`), DLP & `LLMBridgeMode` enums, and DI interfaces (`CapabilityGate`, `QuorumSignalProvider`, `MonotonicAnchorStore`, `HSMAttestationProvider`, `LLMBridgeProvider`) with the Community OSS stub (`CommunityGate`).
- `pkg/codegraph/dcv1` — `DCV1Header`, `DCV1ExtV9` (`dcv1_ext=8`), and `DCV1ExtV10` (`dcv1_ext=9`, magic `DCVA`) wire structures.
- `pkg/codegraph/store` — Read-only `StoreV2..V10` schema constants, `V10GraphNodeRef`, `ResolveStoreTier`, and `StoreNodeKeyIntegrity` (zero SQLite driver dependency).
- `pkg/codegraph/polyroots` — Pure-Go `ExtractPolyglotEntryRoots` (`@KafkaListener`, `sarama`, `box.schema.func`, `XREADGROUP`, MongoDB migrations/watch, ClickHouse materialized views/UDFs) eliminating dead-code false positives on polyglot repositories.
- `pkg/codegraph/ossmcp` — Zero-SQLite 8-tool Community stdio MCP JSON-RPC 2.0 server (`2025-11-25` & `2026-07-28`), strictly logging to `stderr`.
- `cmd/dead-code-checker` (`//go:build !commercial`) — Pure-Go CLI (`version`, `check`, `scan`, `defaults`) superseding [`legacy-python-v0.1.0/`](legacy-python-v0.1.0/README.md) (preserved frozen as a parity archive).
- `cmd/deadcode-graph-mcp` (`//go:build !commercial`) — Static 8-tool Community MCP stdio binary.

## Build & Verify (Zero Commercial / Zero SQLite)

```sh
GOWORK=off CGO_ENABLED=0 go build -trimpath -buildvcs=false -o dead-code-checker ./cmd/dead-code-checker
GOWORK=off CGO_ENABLED=0 go build -trimpath -buildvcs=false -o deadcode-graph-mcp ./cmd/deadcode-graph-mcp
go version -m ./deadcode-graph-mcp
```
