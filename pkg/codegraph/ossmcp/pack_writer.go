package ossmcp

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"codegraph.local/oss/pkg/codegraph/core"
	"codegraph.local/oss/pkg/codegraph/dcv1"
)

// BuildPackFromAnalysis converts a core.AnalysisResult into a canonical DCV1 PackFile (head.v=1, dcv1_ext=9)
// and aligned DCV1ExtV10 columns (cols 98..101).
func BuildPackFromAnalysis(res *core.AnalysisResult) (*PackFile, dcv1.DCV1ExtV10) {
	strIdx := make(map[string]int)
	var stringsTbl []string
	internStr := func(s string) int {
		if idx, ok := strIdx[s]; ok {
			return idx
		}
		idx := len(stringsTbl)
		stringsTbl = append(stringsTbl, s)
		strIdx[s] = idx
		return idx
	}

	fileIdx := make(map[string]int)
	var filesTbl []string
	internFile := func(f string) int {
		if idx, ok := fileIdx[f]; ok {
			return idx
		}
		idx := len(filesTbl)
		filesTbl = append(filesTbl, f)
		fileIdx[f] = idx
		return idx
	}

	langIdx := make(map[string]int)
	var langsTbl []string
	internLang := func(l string) int {
		if l == "" {
			l = "unknown"
		}
		if idx, ok := langIdx[l]; ok {
			return idx
		}
		idx := len(langsTbl)
		langsTbl = append(langsTbl, l)
		langIdx[l] = idx
		return idx
	}

	verdicts := []string{
		string(core.VerdictProved),
		string(core.VerdictUnknownBounded),
		string(core.VerdictRefutedWithWitness),
	}
	verdictIdx := map[core.V3Verdict]int{
		core.VerdictProved:             0,
		core.VerdictUnknownBounded:     1,
		core.VerdictRefutedWithWitness: 2,
	}

	ceilings := []string{
		string(core.CeilingC1SoundComplete),
		string(core.CeilingC2Bounded),
		string(core.CeilingC3Overapprox),
		string(core.CeilingC4OutOfModel),
	}
	ceilingIdx := map[core.DecidabilityCeiling]int{
		core.CeilingC1SoundComplete: 0,
		core.CeilingC2Bounded:       1,
		core.CeilingC3Overapprox:    2,
		core.CeilingC4OutOfModel:    3,
	}

	kindIdx := make(map[string]int)
	var kindsTbl []string
	internKind := func(k string) int {
		if idx, ok := kindIdx[k]; ok {
			return idx
		}
		idx := len(kindsTbl)
		kindsTbl = append(kindsTbl, k)
		kindIdx[k] = idx
		return idx
	}

	edgeKindIdx := make(map[string]int)
	var edgeKindsTbl []string
	internEdgeKind := func(ek string) int {
		if idx, ok := edgeKindIdx[ek]; ok {
			return idx
		}
		idx := len(edgeKindsTbl)
		edgeKindsTbl = append(edgeKindsTbl, ek)
		edgeKindIdx[ek] = idx
		return idx
	}

	nNodes := len(res.Nodes)
	nName := make([]int, nNodes)
	nFile := make([]int, nNodes)
	nLang := make([]int, nNodes)
	nKind := make([]int, nNodes)
	nL0 := make([]int, nNodes)
	nL1 := make([]int, nNodes)
	nVd := make([]int, nNodes)
	nAlive := make([]int, nNodes)
	nM58 := make([]int, nNodes)
	nPar := make([]int, nNodes)
	nRt := make([]int, nNodes)

	for i, n := range res.Nodes {
		nName[i] = internStr(n.Name)
		nFile[i] = internFile(n.File)
		nLang[i] = internLang(n.Lang)
		nKind[i] = internKind(n.Kind)
		nL0[i] = n.StartLine
		nL1[i] = n.EndLine
		nVd[i] = verdictIdx[n.Verdict]
		if n.ReachState == "alive" {
			nAlive[i] = 1
		}
		nM58[i] = ceilingIdx[n.Ceiling]
		nPar[i] = n.ParentNode
		nRt[i] = n.RootNode
	}

	nEdges := len(res.Edges)
	eSrc := make([]int, nEdges)
	eDst := make([]int, nEdges)
	eKd := make([]int, nEdges)
	for i, e := range res.Edges {
		eSrc[i] = e.Src
		eDst[i] = e.Dst
		eKd[i] = internEdgeKind(e.Kind)
	}

	nRoots := len(res.Roots)
	rNode := make([]int, nRoots)
	rKind := make([]int, nRoots)
	for i, r := range res.Roots {
		rNode[i] = r.NodeIdx
		rKind[i] = internKind(r.Kind)
	}

	var rawFindings []json.RawMessage
	for _, f := range res.Findings {
		if b, err := json.Marshal(f); err == nil {
			rawFindings = append(rawFindings, json.RawMessage(b))
		}
	}

	head := res.HeadSHA
	if head == "" {
		head = "working-tree"
	}
	pack := &PackFile{
		Head: dcv1.DCV1Header{
			V:       dcv1.DCV1FormatVersion,
			DCV1Ext: dcv1.DCV1ExtVersionV10,
			Strings: stringsTbl,
			Files:   filesTbl,
			Langs:   langsTbl,
			Tables: dcv1.DCV1Tables{
				Verdicts:  verdicts,
				Kinds:     kindsTbl,
				EdgeKinds: edgeKindsTbl,
				Tiers:     ceilings,
				Trusts:    []string{"high", "bounded"},
				Vis:       []string{"private", "public"},
			},
			Meta: map[string]any{
				"repo":      res.RepoName,
				"head":      head,
				"stamp_utc": time.Now().UTC().Format("2006-01-02 15:04"),
				"scope":     res.Scope,
			},
			Findings: rawFindings,
		},
		Cols: map[string][]int{
			"n_name":  nName,
			"n_file":  nFile,
			"n_lang":  nLang,
			"n_kind":  nKind,
			"n_l0":    nL0,
			"n_l1":    nL1,
			"n_vd":    nVd,
			"n_alive": nAlive,
			"n_m58":   nM58,
			"n_par":   nPar,
			"n_rt":    nRt,
			"e_src":   eSrc,
			"e_dst":   eDst,
			"e_kd":    eKd,
			"r_node":  rNode,
			"r_kind":  rKind,
		},
	}

	ext := dcv1.DCV1ExtV10{
		NNosqlHazardMask:   make([]uint16, nNodes),
		NInmemFiberMask:    make([]uint16, nNodes),
		NBrokerEosMask:     make([]uint16, nNodes),
		NCapvmTardosCohort: make([]uint16, nNodes),
	}
	return pack, ext
}

// WritePackFileGz serializes PackFile into an atomic gzipped graph.json.gz artifact (0600 permissions).
func WritePackFileGz(pack *PackFile, outPath string) error {
	if pack == nil {
		return fmt.Errorf("ossmcp: nil PackFile")
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(pack)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return err
	}
	if _, err := zw.Write(raw); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	tmp := outPath + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, outPath)
}
