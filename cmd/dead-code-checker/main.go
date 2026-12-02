//go:build !commercial

// dead-code-checker (Pure-Go Community CLI, Apache-2.0) supersedes legacy-python-v0.1.0
// with CGO_ENABLED=0 static 18-language execution, .deadcode.toml, git diff scopes,
// polyglot entry-point root recognition (Theorem 65.3), M1..M3 + M58 light ceilings,
// graph.json.gz emission, and DCV1 dcv1_ext=9 ("DCVA", cols 98..101) binary export.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"codegraph.local/oss/pkg/codegraph/core"
	"codegraph.local/oss/pkg/codegraph/dcv1"
	"codegraph.local/oss/pkg/codegraph/ossmcp"
	"codegraph.local/oss/pkg/codegraph/polyroots"
)

const cliVersion = "10.0.0-oss-purego"

type scanReport struct {
	Version        string                        `json:"version"`
	Tier           core.LicenseTier              `json:"tier"`
	Root           string                        `json:"root"`
	HeadSHA        string                        `json:"head_sha,omitempty"`
	Scope          string                        `json:"scope"`
	FullScan       bool                          `json:"full_scan"`
	FilesScanned   int                           `json:"files_scanned"`
	GraphPath      string                        `json:"graph_path,omitempty"`
	DCV1Path       string                        `json:"dcv1_path,omitempty"`
	PolyglotRoots  []polyroots.PolyglotEntryRoot `json:"polyglot_roots"`
	M1Readiness    core.M1ReadinessSummary       `json:"m1_readiness"`
	M2Hotspots     []core.M2RiskHotspot          `json:"m2_hotspots,omitempty"`
	M3Compat       core.M3CompatSurface          `json:"m3_compat"`
	Findings       []core.AnalyzerFinding        `json:"findings"`
	SkippedReasons map[string]int                `json:"skipped_reasons,omitempty"`
}

func main() {
	os.Exit(runWithIO(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string) int {
	return runWithIO(args, os.Stdout, os.Stderr)
}

func runWithIO(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "dead-code-checker %s (pure-go, tier=%s, cgo=0, langs=18)\n",
			cliVersion, core.NewCommunityGate(core.DLPLocalOpen).ActiveTier())
		return 0
	case "defaults":
		fmt.Fprintln(stdout, "[deadcode]")
		fmt.Fprintln(stdout, "enabled = true")
		fmt.Fprintln(stdout, "tests_count = false")
		fmt.Fprintln(stdout, "docs_count = false")
		fmt.Fprintln(stdout, `function_level = "W"`)
		fmt.Fprintln(stdout, `languages = ["go", "py", "js", "ts", "rs", "java", "kt", "c", "cpp", "cs", "php", "rb", "swift", "scala", "dart", "lua", "sh", "sql", "yaml", "toml"]`)
		fmt.Fprintln(stdout, "max_file_bytes = 1000000")
		return 0
	case "check", "scan", "index":
		return runScanOrCheck(args[0], args[1:], stdout, stderr)
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "dead-code-checker: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: dead-code-checker <version|check|scan|index|defaults> [flags] [path]")
}

func runScanOrCheck(sub string, args []string, stdout, stderr io.Writer) int {
	fsFlags := flag.NewFlagSet(sub, flag.ContinueOnError)
	fsFlags.SetOutput(stderr)
	defaultScope := "working"
	if sub == "scan" || sub == "index" {
		defaultScope = "full"
	}
	jsonOut := fsFlags.Bool("json", false, "emit JSON report")
	scope := fsFlags.String("scope", defaultScope, "check scope (full|working|staged|branch)")
	emitGraph := fsFlags.String("emit-graph", "", "output path for compressed graph.json.gz")
	emitDCV1 := fsFlags.String("emit-dcv1", "", "output path for binary DCVA dcv1_ext=9 frame")
	langFlag := fsFlags.String("lang", "", "comma-separated language or group filter")
	pubAPI := fsFlags.String("public-api", "exempt", "exported symbol mode (exempt|report|as-private)")
	foreign := fsFlags.Bool("foreign", false, "audit untrusted external repository")
	workers := fsFlags.Int("jobs", 0, "parallel worker count (0 = GOMAXPROCS)")

	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	validScopes := map[string]bool{"full": true, "working": true, "staged": true, "branch": true}
	sc := strings.ToLower(strings.TrimSpace(*scope))
	if !validScopes[sc] {
		fmt.Fprintf(stderr, "dead-code-checker: invalid --scope %q (want full|working|staged|branch)\n", *scope)
		return 2
	}

	target := "."
	if fsFlags.NArg() > 0 {
		target = fsFlags.Arg(0)
	}
	absRoot, err := filepath.Abs(target)
	if err != nil {
		fmt.Fprintf(stderr, "dead-code-checker: %v\n", err)
		return 1
	}

	var langs []string
	if strings.TrimSpace(*langFlag) != "" {
		langs = strings.Split(*langFlag, ",")
	}

	res, err := core.AnalyzeRepository(context.Background(), absRoot, core.AnalyzeOptions{
		Scope:         sc,
		Languages:     langs,
		PublicAPI:     *pubAPI,
		Foreign:       *foreign,
		UseRepoConfig: !*foreign,
		Workers:       *workers,
	})
	if err != nil {
		fmt.Fprintf(stderr, "dead-code-checker: %v\n", err)
		return 1
	}

	graphOut := strings.TrimSpace(*emitGraph)
	if sub == "index" && graphOut == "" {
		graphOut = filepath.Join(absRoot, "graph.json.gz")
	}
	dcv1Out := strings.TrimSpace(*emitDCV1)

	if graphOut != "" || dcv1Out != "" {
		pack, extCols := ossmcp.BuildPackFromAnalysis(res)
		if graphOut != "" {
			if err := ossmcp.WritePackFileGz(pack, graphOut); err != nil {
				fmt.Fprintf(stderr, "dead-code-checker: emit-graph failed: %v\n", err)
				return 1
			}
		}
		if dcv1Out != "" {
			frame, err := dcv1.EncodeDCV1ExtV10Binary(extCols)
			if err != nil {
				fmt.Fprintf(stderr, "dead-code-checker: encode dcv1 failed: %v\n", err)
				return 1
			}
			if err := os.MkdirAll(filepath.Dir(dcv1Out), 0o700); err != nil {
				fmt.Fprintf(stderr, "dead-code-checker: mkdir dcv1 failed: %v\n", err)
				return 1
			}
			if err := os.WriteFile(dcv1Out, frame, 0o600); err != nil {
				fmt.Fprintf(stderr, "dead-code-checker: write dcv1 failed: %v\n", err)
				return 1
			}
		}
	}

	rep := scanReport{
		Version:        cliVersion,
		Tier:           core.NewCommunityGate(core.DLPLocalOpen).ActiveTier(),
		Root:           absRoot,
		HeadSHA:        res.HeadSHA,
		Scope:          sc,
		FullScan:       res.FullScan,
		FilesScanned:   res.FilesScanned,
		GraphPath:      graphOut,
		DCV1Path:       dcv1Out,
		PolyglotRoots:  res.PolyglotRoots,
		M1Readiness:    res.M1Readiness,
		M2Hotspots:     res.M2Hotspots,
		M3Compat:       res.M3Compat,
		Findings:       res.Findings,
		SkippedReasons: res.SkippedReasons,
	}

	if *jsonOut {
		b, err := core.CanonicalJSON(rep)
		if err != nil {
			b, _ = json.MarshalIndent(rep, "", "  ")
		}
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprintf(stdout, "dead-code-checker %s (%s scope=%s): scanned=%d files, nodes=%d, edges=%d, polyglot_roots=%d, findings=%d\n",
			cliVersion, sub, sc, res.FilesScanned, len(res.Nodes), len(res.Edges), len(res.PolyglotRoots), len(res.Findings))
		for _, r := range res.PolyglotRoots {
			fmt.Fprintf(stdout, "  root [%s] %s (%s:%d binding=%s)\n", r.Framework, r.SymbolID, r.File, r.Line, r.Binding)
		}
		for _, f := range res.Findings {
			fmt.Fprintf(stdout, "  %s %s %s:%d %s [%s/%s] — %s\n",
				f.Level, f.Code, f.File, f.Line, f.Symbol, f.Verdict, f.Ceiling, f.Message)
		}
	}

	for _, f := range res.Findings {
		if f.Level == "E" {
			return 1
		}
	}
	return 0
}
