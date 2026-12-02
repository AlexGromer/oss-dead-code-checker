// Package ossmcp implements the Apache-2.0 8-tool Community stdio JSON-RPC 2.0 MCP server.
// It uses only the Go standard library (zero SQLite, zero commercial dependencies),
// reads graph.json.gz directly, logs strictly to stderr, and supports protocol versions
// 2025-11-25 and 2026-07-28.
package ossmcp

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"codegraph.local/oss/pkg/codegraph/core"
	"codegraph.local/oss/pkg/codegraph/dcv1"
)

const (
	ServerName = "deadcode-graph"
	Version    = "0.2.0-pure-go"

	ProtocolV2025 = "2025-11-25"
	ProtocolV2026 = "2026-07-28"

	BudgetDefault = 1500
	BudgetMin     = 200
	BudgetMax     = 8000
	noteTokens    = 40

	maxGzBytes    = 512 << 20
	maxPlainBytes = 1024 << 20
)

// ToolDef describes one of the 8 Community read-only MCP tools.
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

// CommunityTools returns the 8 read-only Community MCP tool definitions.
func CommunityTools() []ToolDef {
	ro := map[string]any{
		"readOnlyHint":    true,
		"idempotentHint":  true,
		"destructiveHint": false,
		"openWorldHint":   false,
	}
	budgetProp := map[string]any{
		"type":        "integer",
		"description": "token budget of the answer (estimate: bytes/4), default 1500, 200..8000",
		"minimum":     BudgetMin,
		"maximum":     BudgetMax,
	}
	symProps := map[string]any{
		"symbol": map[string]any{"type": "string", "description": "a symbol name, Qual.name, path#qual, node key or file path"},
		"node":   map[string]any{"type": "string", "description": "exact node key; wins over symbol"},
		"budget": budgetProp,
	}
	treeProps := map[string]any{
		"symbol": symProps["symbol"],
		"node":   symProps["node"],
		"depth":  map[string]any{"type": "integer", "description": "levels of the tree, 1..6, default 2", "minimum": 1, "maximum": 6},
		"budget": budgetProp,
	}
	return []ToolDef{
		{
			Name:        "callers",
			Description: "Who calls a symbol: tree of callers up to depth levels, worst verdict first.",
			InputSchema: map[string]any{"type": "object", "properties": treeProps},
			Annotations: ro,
		},
		{
			Name:        "callees",
			Description: "What a symbol calls: tree of callees up to depth levels, worst verdict first.",
			InputSchema: map[string]any{"type": "object", "properties": treeProps},
			Annotations: ro,
		},
		{
			Name:        "why_alive",
			Description: "Why a symbol is alive (chain from a root) or dead (incoming edges that do not count).",
			InputSchema: map[string]any{"type": "object", "properties": symProps},
			Annotations: ro,
		},
		{
			Name:        "dead_in",
			Description: "Dead and suspect symbols of a file, directory, or module.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"path_or_module"},
				"properties": map[string]any{
					"path_or_module": map[string]any{"type": "string", "description": "relative path or module name"},
					"budget":         budgetProp,
				},
			},
			Annotations: ro,
		},
		{
			Name:        "entry_points",
			Description: "Reachability roots (mains, bins, hooks, registered handlers, polyglot consumers) by kind.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"kind":   map[string]any{"type": "string", "description": "filter roots by kind"},
					"budget": budgetProp,
				},
			},
			Annotations: ro,
		},
		{
			Name:        "cross_language",
			Description: "Edges between languages (exec, ffi, schema, broker), grouped by language pair.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":   map[string]any{"type": "string", "description": "limit to edges touching this path"},
					"budget": budgetProp,
				},
			},
			Annotations: ro,
		},
		{
			Name:        "neighbourhood",
			Description: "Symbols within hops edges of a symbol, path, or branch_change.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"symbol":        symProps["symbol"],
					"node":          symProps["node"],
					"path":          map[string]any{"type": "string"},
					"branch_change": map[string]any{"type": "boolean"},
					"hops":          map[string]any{"type": "integer", "minimum": 1, "maximum": 3},
					"budget":        budgetProp,
				},
			},
			Annotations: ro,
		},
		{
			Name:        "repo_map",
			Description: "Compact map of the repository weighted by reachability from roots.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"budget": budgetProp},
			},
			Annotations: ro,
		},
	}
}

// PackFile represents a decoded graph.json.gz pack (head.v == 1).
type PackFile struct {
	Head dcv1.DCV1Header  `json:"head"`
	Cols map[string][]int `json:"cols"`
}

// GraphInfo holds graph freshness and summary metadata for MCP queries.
type GraphInfo struct {
	RepoName  string
	GraphHead string
	NowHead   string
	StampUTC  string
	Scope     string
	Nodes     int
	Edges     int
	Roots     int
	Pack      *PackFile
}

// Server handles Community JSON-RPC 2.0 MCP requests without SQLite or commercial deps.
type Server struct {
	mu      sync.Mutex
	gate    core.CapabilityGate
	packLoc string
	nowHead string
	logOut  io.Writer
	cached  *GraphInfo
}

// NewServer creates a Community MCP Server with the given CapabilityGate (defaults to fail-closed redacted OSS stub).
func NewServer(gate core.CapabilityGate, packPath string, nowHead string, logOut io.Writer) *Server {
	if gate == nil {
		gate = core.NewCommunityGate(core.DLPLocalRedacted)
	}
	if logOut == nil {
		logOut = os.Stderr
	}
	return &Server{
		gate:    gate,
		packLoc: packPath,
		nowHead: nowHead,
		logOut:  logOut,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 requests from in and writes responses to out.
// All diagnostic logs go strictly to s.logOut (os.Stderr).
func (s *Server) ServeStdio(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		resp, hasResp := s.HandleLine([]byte(line))
		if !hasResp {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			fmt.Fprintf(s.logOut, "%s: write error: %v\n", ServerName, err)
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(s.logOut, "%s: read error: %v\n", ServerName, err)
		return err
	}
	return nil
}

// HandleLine processes a single JSON-RPC 2.0 line and returns (response, shouldReply).
func (s *Server) HandleLine(line []byte) (rpcResponse, bool) {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return rpcResponse{
			JSONRPC: "2.0",
			Error:   &rpcError{Code: -32700, Message: "parse error"},
		}, true
	}
	if req.Method == "" {
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32600, Message: "invalid request"},
		}, true
	}
	if strings.HasPrefix(req.Method, "notifications/") && len(req.ID) == 0 {
		return rpcResponse{}, false
	}

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		proto := negotiateProtocol(p.ProtocolVersion)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": proto,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    ServerName,
					"version": Version,
				},
				"instructions": "Read-only 8-tool Community view over graph.json.gz (0-SQLite). Answers name graph HEAD and stale status.",
			},
		}, true

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": CommunityTools(),
			},
		}, true

	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid params"},
			}, true
		}
		text, isErr := s.callTool(p.Name, p.Arguments)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
				"isError": isErr,
			},
		}, true

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}, true
	}
}

func negotiateProtocol(clientVer string) string {
	switch clientVer {
	case ProtocolV2026:
		return ProtocolV2026
	case ProtocolV2025:
		return ProtocolV2025
	default:
		return ProtocolV2026
	}
}

func (s *Server) loadGraphInfo() (*GraphInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cached != nil {
		return s.cached, nil
	}
	path := s.packLoc
	if path == "" {
		path = os.Getenv("DEADCODE_GRAPH_PACK")
	}
	if path == "" {
		return nil, fmt.Errorf("no graph.json.gz configured; set DEADCODE_GRAPH_PACK or run deadcode check")
	}
	info, err := LoadPackFile(path, s.nowHead)
	if err != nil {
		return nil, err
	}
	s.cached = info
	return info, nil
}

// LoadPackFile decodes a gzipped graph.json.gz pack without SQLite.
func LoadPackFile(path string, nowHead string) (*GraphInfo, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() > maxGzBytes {
		return nil, fmt.Errorf("%s exceeds maxGzBytes", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	body, err := io.ReadAll(io.LimitReader(zr, maxPlainBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxPlainBytes {
		return nil, fmt.Errorf("%s exceeds maxPlainBytes", path)
	}
	var pk PackFile
	if err := json.Unmarshal(body, &pk); err != nil {
		return nil, err
	}
	if pk.Head.V != dcv1.DCV1FormatVersion {
		return nil, fmt.Errorf("unsupported pack version %d (want %d)", pk.Head.V, dcv1.DCV1FormatVersion)
	}
	repoName := filepath.Base(filepath.Dir(path))
	if v, ok := pk.Head.Meta["repo"].(string); ok && v != "" {
		repoName = v
	}
	graphHead, _ := pk.Head.Meta["head"].(string)
	stampUTC, _ := pk.Head.Meta["stamp_utc"].(string)
	if stampUTC == "" {
		stampUTC = "2026-12-01 00:00"
	}
	scope, _ := pk.Head.Meta["scope"].(string)
	if scope == "" {
		scope = "branch"
	}
	return &GraphInfo{
		RepoName:  repoName,
		GraphHead: graphHead,
		NowHead:   nowHead,
		StampUTC:  stampUTC,
		Scope:     scope,
		Nodes:     len(pk.Cols["n_name"]),
		Edges:     len(pk.Cols["e_src"]),
		Roots:     len(pk.Cols["r_node"]),
		Pack:      &pk,
	}, nil
}

var communityToolLoBits = map[string][]uint{
	"callers":        {core.EngineBitDeadcodeV2},
	"callees":        {core.EngineBitDeadcodeV2},
	"why_alive":      {core.EngineBitDeadcodeV2},
	"dead_in":        {core.EngineBitDeadcodeV2, 58},
	"entry_points":   {core.EngineBitDeadcodeV2},
	"cross_language": {core.EngineBitDeadcodeV2},
	"neighbourhood":  {core.EngineBitDeadcodeV2, 2},
	"repo_map":       {core.EngineBitDeadcodeV2, 1},
}

type graphAdjEdge struct {
	to   int
	kind string
}

type graphAdj struct {
	out   map[int][]graphAdjEdge
	in    map[int][]graphAdjEdge
	roots map[int]string
}

func buildGraphAdjacency(g *GraphInfo) graphAdj {
	nNodes := len(g.Pack.Cols["n_name"])
	adj := graphAdj{
		out:   make(map[int][]graphAdjEdge, nNodes),
		in:    make(map[int][]graphAdjEdge, nNodes),
		roots: make(map[int]string),
	}
	eSrc := g.Pack.Cols["e_src"]
	eDst := g.Pack.Cols["e_dst"]
	eKd := g.Pack.Cols["e_kd"]
	for i := 0; i < len(eSrc) && i < len(eDst); i++ {
		s, d := eSrc[i], eDst[i]
		if s < 0 || s >= nNodes || d < 0 || d >= nNodes {
			continue
		}
		ek := lookupTable(g.Pack.Head.Tables.EdgeKinds, idxAt(eKd, i))
		adj.out[s] = append(adj.out[s], graphAdjEdge{to: d, kind: ek})
		adj.in[d] = append(adj.in[d], graphAdjEdge{to: s, kind: ek})
	}
	rNodes := g.Pack.Cols["r_node"]
	rKinds := g.Pack.Cols["r_kind"]
	for i, rn := range rNodes {
		if rn < 0 || rn >= nNodes {
			continue
		}
		adj.roots[rn] = lookupTable(g.Pack.Head.Tables.Kinds, idxAt(rKinds, i))
	}
	return adj
}

func nodeDetails(g *GraphInfo, idx int) (name, file, vd string) {
	name = lookupStr(g.Pack.Head.Strings, idxAt(g.Pack.Cols["n_name"], idx))
	file = lookupStr(g.Pack.Head.Files, idxAt(g.Pack.Cols["n_file"], idx))
	vd = lookupTable(g.Pack.Head.Tables.Verdicts, idxAt(g.Pack.Cols["n_vd"], idx))
	return name, file, vd
}

func resolveGraphTargets(g *GraphInfo, nodeKey, symbol string) []int {
	nNodes := len(g.Pack.Cols["n_name"])
	nodeKey = strings.TrimSpace(nodeKey)
	symbol = strings.TrimSpace(symbol)
	var out []int
	for i := 0; i < nNodes; i++ {
		name, file, _ := nodeDetails(g, i)
		if nodeKey != "" {
			if name == nodeKey || file+"#"+name == nodeKey {
				out = append(out, i)
			}
			continue
		}
		if symbol != "" && (strings.Contains(name, symbol) || strings.Contains(file, symbol)) {
			out = append(out, i)
		}
	}
	return out
}

func clampDepth(args map[string]any) int {
	d := 2
	for _, key := range []string{"hops", "depth"} {
		if raw, ok := args[key]; ok {
			switch v := raw.(type) {
			case float64:
				d = int(v)
			case int:
				d = v
			}
			break
		}
	}
	if d < 1 {
		return 1
	}
	if d > 6 {
		return 6
	}
	return d
}

func isUnsafeTraversalArg(p string) bool {
	s := strings.TrimSpace(p)
	if s == "" {
		return false
	}
	if strings.ContainsRune(s, 0) || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "\\") {
		return true
	}
	norm := strings.ReplaceAll(s, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func traverseDirectedBFS(g *GraphInfo, starts []int, adj map[int][]graphAdjEdge, maxDepth int, reverse bool) []string {
	type qItem struct {
		node int
		dist int
		from int
		kind string
	}
	visited := make(map[int]bool, len(starts)*4)
	queue := make([]qItem, 0, len(starts)*4)
	for _, s := range starts {
		visited[s] = true
		queue = append(queue, qItem{node: s, dist: 0})
	}
	var lines []string
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		if cur.dist > 0 {
			cName, cFile, cVd := nodeDetails(g, cur.node)
			fName, _, _ := nodeDetails(g, cur.from)
			if reverse {
				lines = append(lines, fmt.Sprintf("caller[d=%d]: %s --(%s)--> %s [%s] %s", cur.dist, cName, cur.kind, fName, cVd, cFile))
			} else {
				lines = append(lines, fmt.Sprintf("callee[d=%d]: %s --(%s)--> %s [%s] %s", cur.dist, fName, cur.kind, cName, cVd, cFile))
			}
		}
		if cur.dist >= maxDepth {
			continue
		}
		for _, e := range adj[cur.node] {
			if visited[e.to] {
				continue
			}
			visited[e.to] = true
			queue = append(queue, qItem{node: e.to, dist: cur.dist + 1, from: cur.node, kind: e.kind})
		}
	}
	return lines
}

func traceWhyAlive(g *GraphInfo, starts []int, adj graphAdj) []string {
	type parentStep struct {
		prev int
		kind string
	}
	parent := make(map[int]parentStep, len(g.Pack.Cols["n_name"]))
	rootOf := make(map[int]int, len(g.Pack.Cols["n_name"]))
	var queue []int
	rootIDs := make([]int, 0, len(adj.roots))
	for r := range adj.roots {
		rootIDs = append(rootIDs, r)
	}
	sort.Ints(rootIDs)
	for _, r := range rootIDs {
		rootOf[r] = r
		parent[r] = parentStep{prev: -1}
		queue = append(queue, r)
	}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		for _, e := range adj.out[cur] {
			if _, seen := parent[e.to]; seen {
				continue
			}
			parent[e.to] = parentStep{prev: cur, kind: e.kind}
			rootOf[e.to] = rootOf[cur]
			queue = append(queue, e.to)
		}
	}
	var lines []string
	for _, tgt := range starts {
		tName, tFile, tVd := nodeDetails(g, tgt)
		if _, alive := parent[tgt]; !alive {
			var incoming []string
			for _, ie := range adj.in[tgt] {
				srcName, _, _ := nodeDetails(g, ie.to)
				incoming = append(incoming, fmt.Sprintf("%s(%s)", srcName, ie.kind))
			}
			sort.Strings(incoming)
			if len(incoming) > 0 {
				lines = append(lines, fmt.Sprintf("dead/unreachable from roots: %s [%s] %s (non-root callers: %s)", tName, tVd, tFile, strings.Join(incoming, ", ")))
			} else {
				lines = append(lines, fmt.Sprintf("dead/unreachable from roots: %s [%s] %s", tName, tVd, tFile))
			}
			continue
		}
		var path []int
		var edgeKinds []string
		for cur := tgt; cur >= 0; {
			path = append(path, cur)
			p := parent[cur]
			if p.prev >= 0 {
				edgeKinds = append(edgeKinds, p.kind)
			}
			cur = p.prev
		}
		var chain strings.Builder
		rootID := path[len(path)-1]
		rName, _, _ := nodeDetails(g, rootID)
		fmt.Fprintf(&chain, "root[%s] %s", adj.roots[rootID], rName)
		for i := len(path) - 2; i >= 0; i-- {
			nName, _, _ := nodeDetails(g, path[i])
			fmt.Fprintf(&chain, " --(%s)--> %s", edgeKinds[i], nName)
		}
		lines = append(lines, fmt.Sprintf("alive: %s [%s] %s", chain.String(), tVd, tFile))
	}
	return lines
}

func traverseUndirectedNeighbourhood(g *GraphInfo, starts []int, adj graphAdj, maxDepth int) []string {
	type qItem struct {
		node int
		dist int
	}
	visited := make(map[int]bool, len(g.Pack.Cols["n_name"]))
	queue := make([]qItem, 0, len(starts)*4)
	for _, s := range starts {
		visited[s] = true
		queue = append(queue, qItem{node: s, dist: 0})
	}
	var lines []string
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		cName, cFile, cVd := nodeDetails(g, cur.node)
		lines = append(lines, fmt.Sprintf("node[d=%d]: %s [%s] %s", cur.dist, cName, cVd, cFile))
		if cur.dist >= maxDepth {
			continue
		}
		for _, e := range adj.out[cur.node] {
			tName, _, _ := nodeDetails(g, e.to)
			lines = append(lines, fmt.Sprintf("edge[d=%d]: %s --(%s)--> %s", cur.dist+1, cName, e.kind, tName))
			if !visited[e.to] {
				visited[e.to] = true
				queue = append(queue, qItem{node: e.to, dist: cur.dist + 1})
			}
		}
		for _, e := range adj.in[cur.node] {
			sName, _, _ := nodeDetails(g, e.to)
			lines = append(lines, fmt.Sprintf("edge[d=%d]: %s --(%s)--> %s", cur.dist+1, sName, e.kind, cName))
			if !visited[e.to] {
				visited[e.to] = true
				queue = append(queue, qItem{node: e.to, dist: cur.dist + 1})
			}
		}
	}
	return lines
}

func (s *Server) callTool(name string, args map[string]any) (string, bool) {
	reqBits, ok := communityToolLoBits[name]
	if !ok {
		return fmt.Sprintf("unknown or non-community tool %q (OSS supports 8 tools)", name), true
	}
	for _, bit := range reqBits {
		if !s.gate.IsEngineEnabled(bit) {
			return fmt.Sprintf("community gate bit %d disabled for %q", bit, name), true
		}
	}
	dlp := s.gate.ScrubMode()
	if !core.ValidDLPMode(dlp) {
		return fmt.Sprintf("invalid DLPMode %q (fail closed)", dlp), true
	}
	mustScrub := dlp == core.DLPLocalRedacted || dlp == core.DLPLocalRestricted

	g, err := s.loadGraphInfo()
	if err != nil {
		return err.Error(), true
	}

	budget := BudgetDefault
	if raw, ok := args["budget"]; ok {
		switch v := raw.(type) {
		case float64:
			budget = int(v)
		case int:
			budget = v
		}
	}
	budget = clampBudget(budget)

	adj := buildGraphAdjacency(g)
	var lines []string
	switch name {
	case "repo_map":
		type modStat struct {
			files []string
			alive int
			total int
		}
		byMod := make(map[string]*modStat)
		for _, f := range g.Pack.Head.Files {
			mod := filepath.ToSlash(filepath.Dir(f))
			if byMod[mod] == nil {
				byMod[mod] = &modStat{}
			}
			byMod[mod].files = append(byMod[mod].files, f)
		}
		nAliveCol := g.Pack.Cols["n_alive"]
		for i := range g.Pack.Cols["n_name"] {
			f := lookupStr(g.Pack.Head.Files, idxAt(g.Pack.Cols["n_file"], i))
			mod := filepath.ToSlash(filepath.Dir(f))
			if byMod[mod] == nil {
				byMod[mod] = &modStat{}
			}
			byMod[mod].total++
			vd := lookupTable(g.Pack.Head.Tables.Verdicts, idxAt(g.Pack.Cols["n_vd"], i))
			if (len(nAliveCol) == len(g.Pack.Cols["n_name"]) && nAliveCol[i] == 1) || (len(nAliveCol) == 0 && vd == string(core.VerdictProved)) {
				byMod[mod].alive++
			}
		}
		var mods []string
		for m := range byMod {
			mods = append(mods, m)
		}
		sort.Strings(mods)
		for _, m := range mods {
			st := byMod[m]
			lines = append(lines, fmt.Sprintf("module: %s (alive=%d/%d symbols, files=%d)", m, st.alive, st.total, len(st.files)))
			sort.Strings(st.files)
			for _, f := range st.files {
				lines = append(lines, fmt.Sprintf("file: %s", f))
			}
		}
	case "entry_points":
		kindFilter, _ := args["kind"].(string)
		for i, rNode := range g.Pack.Cols["r_node"] {
			kindName := lookupTable(g.Pack.Head.Tables.Kinds, idxAt(g.Pack.Cols["r_kind"], i))
			if kindFilter != "" && !strings.Contains(kindName, kindFilter) {
				continue
			}
			sym := lookupStr(g.Pack.Head.Strings, idxAt(g.Pack.Cols["n_name"], rNode))
			file := lookupStr(g.Pack.Head.Files, idxAt(g.Pack.Cols["n_file"], rNode))
			lines = append(lines, fmt.Sprintf("root[%d] kind=%s symbol=%s file=%s", rNode, kindName, sym, file))
		}
	case "dead_in":
		pathOrMod, _ := args["path_or_module"].(string)
		if strings.TrimSpace(pathOrMod) == "" {
			return "give `path_or_module`", true
		}
		if isUnsafeTraversalArg(pathOrMod) {
			return "path traversal outside repository root is forbidden", true
		}
		nAliveCol := g.Pack.Cols["n_alive"]
		nM58Col := g.Pack.Cols["n_m58"]
		for i, nNameIdx := range g.Pack.Cols["n_name"] {
			file := lookupStr(g.Pack.Head.Files, idxAt(g.Pack.Cols["n_file"], i))
			if !strings.Contains(file, pathOrMod) {
				continue
			}
			vd := lookupTable(g.Pack.Head.Tables.Verdicts, idxAt(g.Pack.Cols["n_vd"], i))
			if len(nAliveCol) == len(g.Pack.Cols["n_name"]) && nAliveCol[i] == 1 {
				continue
			}
			sym := lookupStr(g.Pack.Head.Strings, nNameIdx)
			if len(nM58Col) == len(g.Pack.Cols["n_name"]) && len(g.Pack.Head.Tables.Tiers) > 0 {
				ceil := lookupTable(g.Pack.Head.Tables.Tiers, idxAt(nM58Col, i))
				lines = append(lines, fmt.Sprintf("%s [%s] (%s) %s", sym, vd, ceil, file))
			} else {
				lines = append(lines, fmt.Sprintf("%s [%s] %s", sym, vd, file))
			}
		}
	case "callers", "callees", "why_alive", "neighbourhood":
		sym, _ := args["symbol"].(string)
		nodeKey, _ := args["node"].(string)
		pathArg, _ := args["path"].(string)
		if isUnsafeTraversalArg(pathArg) || isUnsafeTraversalArg(sym) {
			return "path traversal outside repository root is forbidden", true
		}
		depth := clampDepth(args)
		searchTarget := sym
		if searchTarget == "" && pathArg != "" {
			searchTarget = pathArg
		}
		targets := resolveGraphTargets(g, nodeKey, searchTarget)
		if strings.TrimSpace(nodeKey) == "" && strings.TrimSpace(searchTarget) == "" {
			if name != "neighbourhood" {
				return "give `symbol` or `node`", true
			}
			for r := range adj.roots {
				targets = append(targets, r)
			}
			sort.Ints(targets)
		}
		if len(targets) == 0 {
			lines = append(lines, fmt.Sprintf("%s: no matching node", name))
		} else {
			switch name {
			case "callers":
				lines = traverseDirectedBFS(g, targets, adj.in, depth, true)
			case "callees":
				lines = traverseDirectedBFS(g, targets, adj.out, depth, false)
			case "why_alive":
				lines = traceWhyAlive(g, targets, adj)
			case "neighbourhood":
				lines = traverseUndirectedNeighbourhood(g, targets, adj, depth)
			}
		}
	case "cross_language":
		pathFilter, _ := args["path"].(string)
		if isUnsafeTraversalArg(pathFilter) {
			return "path traversal outside repository root is forbidden", true
		}
		nLangCol := g.Pack.Cols["n_lang"]
		hasLangCol := len(nLangCol) == len(g.Pack.Cols["n_name"]) && len(g.Pack.Head.Langs) > 0
		for i, src := range g.Pack.Cols["e_src"] {
			dst := idxAt(g.Pack.Cols["e_dst"], i)
			fSrc := lookupStr(g.Pack.Head.Files, idxAt(g.Pack.Cols["n_file"], src))
			fDst := lookupStr(g.Pack.Head.Files, idxAt(g.Pack.Cols["n_file"], dst))
			if pathFilter != "" && !strings.Contains(fSrc, pathFilter) && !strings.Contains(fDst, pathFilter) {
				continue
			}
			ek := lookupTable(g.Pack.Head.Tables.EdgeKinds, idxAt(g.Pack.Cols["e_kd"], i))
			if hasLangCol {
				lSrc := lookupStr(g.Pack.Head.Langs, idxAt(nLangCol, src))
				lDst := lookupStr(g.Pack.Head.Langs, idxAt(nLangCol, dst))
				isCrossKind := ek == "exec" || ek == "ffi" || ek == "schema" || ek == "broker"
				if lSrc == lDst && !isCrossKind {
					continue
				}
				sName := lookupStr(g.Pack.Head.Strings, idxAt(g.Pack.Cols["n_name"], src))
				dName := lookupStr(g.Pack.Head.Strings, idxAt(g.Pack.Cols["n_name"], dst))
				lines = append(lines, fmt.Sprintf("[%s -> %s] %s -> %s (%s)", lSrc, lDst, sName, dName, ek))
			} else {
				sName := lookupStr(g.Pack.Head.Strings, idxAt(g.Pack.Cols["n_name"], src))
				dName := lookupStr(g.Pack.Head.Strings, idxAt(g.Pack.Cols["n_name"], dst))
				lines = append(lines, fmt.Sprintf("%s -> %s (%s)", sName, dName, ek))
			}
		}
	}
	sort.Strings(lines)
	return renderOutput(g, lines, budget, mustScrub), false
}

func renderOutput(g *GraphInfo, body []string, budget int, mustScrub bool) string {
	head := formatHeader(g)
	if mustScrub {
		for i, h := range head {
			head[i], _ = core.ScrubDLPText(h)
		}
		if len(body) > 0 {
			scrubbed, _ := core.ScrubDLPText(strings.Join(body, "\n"))
			body = strings.Split(scrubbed, "\n")
		}
	}
	var lines []string
	used := 0
	for _, h := range head {
		t := tokens(h) + 1
		if used+t > budget {
			avail := budget - used
			if avail <= 1 {
				break
			}
			maxBytes := (avail - 1) * 4
			if len(h) > maxBytes {
				h = h[:maxBytes]
			}
			t = tokens(h) + 1
		}
		lines = append(lines, h)
		used += t
	}
	room := budget - noteTokens
	if room < used {
		room = used
	}
	all := used
	for _, l := range body {
		all += tokens(l) + 1
	}
	if all <= budget {
		room = budget
	}
	kept := 0
	for _, l := range body {
		t := tokens(l) + 1
		if used+t > room {
			break
		}
		lines = append(lines, l)
		used += t
		kept++
	}
	if cut := len(body) - kept; cut > 0 && used+noteTokens <= budget {
		lines = append(lines, fmt.Sprintf("[cut %d of %d lines to stay within %d tokens (estimate): raise budget (at most %d)]", cut, len(body), budget, BudgetMax))
	}
	return strings.Join(lines, "\n")
}

func formatHeader(g *GraphInfo) []string {
	gh := g.GraphHead
	if gh == "" {
		gh = "unknown"
	}
	l1 := fmt.Sprintf("graph: %s @ %s, %s UTC, %s run, %d nodes / %d edges", g.RepoName, shortHead(gh), g.StampUTC, g.Scope, g.Nodes, g.Edges)
	if g.GraphHead == "" || g.NowHead == "" {
		return []string{l1, "head not compared"}
	}
	if g.GraphHead == g.NowHead || shortHead(g.GraphHead) == shortHead(g.NowHead) {
		return []string{l1 + "; HEAD matches"}
	}
	return []string{l1, fmt.Sprintf("stale: graph is %s, HEAD is %s", shortHead(g.GraphHead), shortHead(g.NowHead))}
}

func shortHead(h string) string {
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

func tokens(s string) int { return (len(s) + 3) / 4 }

func clampBudget(b int) int {
	if b <= 0 {
		return BudgetDefault
	}
	if b < BudgetMin {
		return BudgetMin
	}
	if b > BudgetMax {
		return BudgetMax
	}
	return b
}

func idxAt(s []int, i int) int {
	if i < 0 || i >= len(s) {
		return -1
	}
	return s[i]
}

func lookupStr(s []string, idx int) string {
	if idx < 0 || idx >= len(s) {
		return ""
	}
	return s[idx]
}

func lookupTable(t []string, idx int) string {
	if idx < 0 || idx >= len(t) {
		return "unknown"
	}
	return t[idx]
}
