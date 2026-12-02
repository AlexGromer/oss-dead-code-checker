package core

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DecidabilityCeiling encodes M58 light honest decidability boundaries in the OSS core.
type DecidabilityCeiling string

const (
	CeilingC1SoundComplete DecidabilityCeiling = "C1_SOUND_COMPLETE"
	CeilingC2Bounded       DecidabilityCeiling = "C2_BOUNDED"
	CeilingC3Overapprox    DecidabilityCeiling = "C3_OVERAPPROX"
	CeilingC4OutOfModel    DecidabilityCeiling = "C4_OUT_OF_MODEL"
)

// DeadcodeConfig holds the validated configuration parsed from .deadcode.toml or .dead-code-checker.toml.
type DeadcodeConfig struct {
	Enabled           bool     `json:"enabled"`
	TestsCount        bool     `json:"tests_count"`
	DocsCount         bool     `json:"docs_count"`
	FunctionLevel     string   `json:"function_level"`
	FunctionLevelDirs []string `json:"function_level_dirs"`
	StrictDirs        []string `json:"strict_dirs"`
	Languages         []string `json:"languages"`
	ExemptDirs        []string `json:"exempt_dirs"`
	Ignore            []string `json:"ignore"`
	IgnorePaths       []string `json:"ignore_paths"`
	ConfigFiles       []string `json:"config_files"`
	Entrypoints       []string `json:"entrypoints"`
	CustomRoots       []string `json:"custom_roots"`
	MaxFileBytes      int64    `json:"max_file_bytes"`
}

// AnalyzerFinding represents a single Deadcode v2 or M1..M3 / M58 light finding.
type AnalyzerFinding struct {
	Code       string              `json:"code"`
	Level      string              `json:"level"`
	File       string              `json:"file"`
	Line       int                 `json:"line"`
	Symbol     string              `json:"symbol,omitempty"`
	Message    string              `json:"message"`
	Engine     string              `json:"engine"`
	Verdict    V3Verdict           `json:"verdict"`
	Ceiling    DecidabilityCeiling `json:"ceiling"`
	Confidence int                 `json:"confidence,omitempty"`
}

// All18LanguageTags lists the 18 canonical Deadcode v2 language tags plus legacy-python extra tags.
var All18LanguageTags = []string{
	"go", "py", "js", "ts", "rs",
	"java", "kt", "c", "cpp", "cs",
	"php", "rb", "swift", "scala", "dart",
	"lua", "sh", "sql", "yaml", "toml",
	"css", "ex", "hs", "r",
}

// DefaultDeadcodeConfig returns deterministic defaults aligned with legacy-python-v0.1.0 + v10 18-language support.
func DefaultDeadcodeConfig() DeadcodeConfig {
	return DeadcodeConfig{
		Enabled:       true,
		TestsCount:    false,
		DocsCount:     false,
		FunctionLevel: "W",
		StrictDirs:    []string{"hooks", "bin"},
		Languages:     append([]string(nil), All18LanguageTags...),
		ExemptDirs: []string{
			"tests", "test", "fixtures", "testdata", "docs", "examples",
			"staging", "templates", "archive", "_archived", "vendor",
			"third_party", "node_modules", "migrations", "legacy-python-v0.1.0",
		},
		ConfigFiles: []string{
			"*config*", "*settings*", "*flags*", "*options*",
			"*defaults*", "*features*", "*.toml", "*.ini", "*.properties",
		},
		MaxFileBytes: 1_000_000,
	}
}

// ResolveLanguageSet expands group tags ("core", "A", "B", "C", "all") and aliases into canonical tags.
func ResolveLanguageSet(tags []string) map[string]bool {
	out := make(map[string]bool, len(All18LanguageTags))
	addMany := func(items ...string) {
		for _, it := range items {
			out[it] = true
		}
	}
	if len(tags) == 0 {
		addMany(All18LanguageTags...)
		return out
	}
	for _, raw := range tags {
		for _, tok := range strings.Split(raw, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			switch t {
			case "":
			case "all", "18":
				addMany(All18LanguageTags...)
			case "core":
				addMany("py", "sh", "js", "ts", "go", "rs")
			case "a":
				addMany("java", "c", "cpp", "cs", "kt", "swift", "scala", "dart", "php")
			case "b":
				addMany("rb", "lua", "ex", "hs", "r")
			case "c_group", "style":
				addMany("css")
			case "c":
				// Note: in legacy-python "C" uppercase meant CSS group while "c" lowercase meant C/C++.
				if strings.TrimSpace(tok) == "C" {
					addMany("css")
				} else {
					addMany("c", "cpp")
				}
			case "js", "javascript":
				addMany("js", "ts")
			case "ts", "typescript":
				addMany("ts", "js")
			case "python":
				addMany("py")
			case "rust":
				addMany("rs")
			case "kotlin":
				addMany("kt")
			case "csharp", "c#":
				addMany("cs")
			case "ruby":
				addMany("rb")
			case "shell", "bash":
				addMany("sh")
			case "config", "yml":
				addMany("yaml", "toml")
			default:
				out[t] = true
				if t == "c" {
					out["cpp"] = true
				}
			}
		}
	}
	return out
}

// LoadDeadcodeConfig loads and validates .deadcode.toml or .dead-code-checker.toml from rootDir.
// Never follows symlinks or paths escaping rootDir.
func LoadDeadcodeConfig(rootDir string) (DeadcodeConfig, []AnalyzerFinding) {
	cfg := DefaultDeadcodeConfig()
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return cfg, nil
	}
	rootReal, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		rootReal = absRoot
	}

	candidates := []string{".deadcode.toml", ".dead-code-checker.toml"}
	for _, rel := range candidates {
		full := filepath.Join(rootReal, rel)
		lst, err := os.Lstat(full)
		if err != nil {
			continue
		}
		if lst.Mode()&os.ModeSymlink != 0 || !lst.Mode().IsRegular() {
			return cfg, []AnalyzerFinding{{
				Code:    "deadcode.bad-config",
				Level:   "W",
				File:    rel,
				Message: "config ignored: symlink or non-regular file",
				Engine:  "DeadcodeV2",
				Verdict: VerdictUnknownBounded,
				Ceiling: CeilingC1SoundComplete,
			}}
		}
		realCfg, err := filepath.EvalSymlinks(full)
		if err != nil || (realCfg != rootReal && !strings.HasPrefix(realCfg, rootReal+string(os.PathSeparator))) {
			return cfg, []AnalyzerFinding{{
				Code:    "deadcode.bad-config",
				Level:   "W",
				File:    rel,
				Message: "config ignored: resolves outside repository root",
				Engine:  "DeadcodeV2",
				Verdict: VerdictUnknownBounded,
				Ceiling: CeilingC1SoundComplete,
			}}
		}
		if lst.Size() > 1<<20 {
			return cfg, []AnalyzerFinding{{
				Code:    "deadcode.bad-config",
				Level:   "E",
				File:    rel,
				Message: "config exceeds 1 MiB safety bound",
				Engine:  "DeadcodeV2",
				Verdict: VerdictRefutedWithWitness,
				Ceiling: CeilingC1SoundComplete,
			}}
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			return cfg, nil
		}
		return ParseDeadcodeTOMLBytes(rel, raw)
	}
	return cfg, nil
}

var knownDeadcodeTOMLKeys = map[string]string{
	"enabled":             "bool",
	"tests_count":         "bool",
	"docs_count":          "bool",
	"function_level":      "string",
	"function_level_dirs": "list",
	"strict_dirs":         "list",
	"languages":           "list",
	"exempt_dirs":         "list",
	"ignore":              "list",
	"ignore_paths":        "list",
	"config_files":        "list",
	"entrypoints":         "list",
	"custom_roots":        "list",
	"max_file_bytes":      "int",
}

// ParseDeadcodeTOMLBytes parses a [deadcode] TOML configuration blob using only the Go standard library.
func ParseDeadcodeTOMLBytes(fileName string, raw []byte) (DeadcodeConfig, []AnalyzerFinding) {
	cfg := DefaultDeadcodeConfig()
	var problems []AnalyzerFinding
	if bytes.IndexByte(raw, 0) >= 0 {
		problems = append(problems, AnalyzerFinding{
			Code: "deadcode.bad-config", Level: "E", File: fileName,
			Message: "binary NUL byte in TOML config", Engine: "DeadcodeV2",
			Verdict: VerdictRefutedWithWitness, Ceiling: CeilingC1SoundComplete,
		})
		return cfg, problems
	}

	text := strings.TrimPrefix(string(raw), "\ufeff")
	lines := strings.Split(text, "\n")
	section := ""

	for i := 0; i < len(lines); i++ {
		ln := stripTOMLComment(lines[i])
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if strings.HasPrefix(ln, "[") {
			if !strings.HasSuffix(ln, "]") {
				problems = append(problems, AnalyzerFinding{
					Code: "deadcode.bad-config", Level: "E", File: fileName, Line: i + 1,
					Message: "unclosed TOML section header", Engine: "DeadcodeV2",
					Verdict: VerdictRefutedWithWitness, Ceiling: CeilingC1SoundComplete,
				})
				return cfg, problems
			}
			section = strings.TrimSpace(ln[1 : len(ln)-1])
			continue
		}
		eq := strings.IndexByte(ln, '=')
		if eq <= 0 {
			problems = append(problems, AnalyzerFinding{
				Code: "deadcode.bad-config", Level: "E", File: fileName, Line: i + 1,
				Message: "malformed TOML key=value statement", Engine: "DeadcodeV2",
				Verdict: VerdictRefutedWithWitness, Ceiling: CeilingC1SoundComplete,
			})
			continue
		}
		if section != "deadcode" && section != "" {
			continue
		}
		key := strings.Trim(strings.TrimSpace(ln[:eq]), `"'`)
		valRaw := strings.TrimSpace(ln[eq+1:])
		// Join multi-line array [...]
		for strings.HasPrefix(valRaw, "[") && !strings.HasSuffix(valRaw, "]") && i+1 < len(lines) {
			i++
			valRaw += " " + strings.TrimSpace(stripTOMLComment(lines[i]))
		}

		kind, ok := knownDeadcodeTOMLKeys[key]
		if !ok {
			knownList := make([]string, 0, len(knownDeadcodeTOMLKeys))
			for k := range knownDeadcodeTOMLKeys {
				knownList = append(knownList, k)
			}
			sort.Strings(knownList)
			problems = append(problems, AnalyzerFinding{
				Code:    "deadcode.bad-config",
				Level:   "E",
				File:    fileName,
				Line:    i + 1,
				Message: fmt.Sprintf("unknown key %q in [deadcode] (known: %s)", key, strings.Join(knownList, ", ")),
				Engine:  "DeadcodeV2",
				Verdict: VerdictRefutedWithWitness,
				Ceiling: CeilingC1SoundComplete,
			})
			continue
		}

		switch kind {
		case "bool":
			if valRaw != "true" && valRaw != "false" {
				problems = append(problems, badTypeFinding(fileName, i+1, key, "boolean"))
				continue
			}
			b := valRaw == "true"
			switch key {
			case "enabled":
				cfg.Enabled = b
			case "tests_count":
				cfg.TestsCount = b
			case "docs_count":
				cfg.DocsCount = b
			}
		case "int":
			cleaned := strings.ReplaceAll(valRaw, "_", "")
			v, err := strconv.ParseInt(cleaned, 10, 64)
			if err != nil || v <= 0 {
				problems = append(problems, badTypeFinding(fileName, i+1, key, "positive integer"))
				continue
			}
			if key == "max_file_bytes" {
				if v > 64<<20 {
					v = 64 << 20
				}
				cfg.MaxFileBytes = v
			}
		case "string":
			s, ok := unquoteTOMLString(valRaw)
			if !ok || (key == "function_level" && s != "W" && s != "E") {
				problems = append(problems, badTypeFinding(fileName, i+1, key, `"W" or "E"`))
				continue
			}
			cfg.FunctionLevel = s
		case "list":
			arr, ok := parseTOMLStringArray(valRaw)
			if !ok {
				problems = append(problems, badTypeFinding(fileName, i+1, key, "array of strings"))
				continue
			}
			switch key {
			case "function_level_dirs":
				cfg.FunctionLevelDirs = arr
			case "strict_dirs":
				cfg.StrictDirs = arr
			case "languages":
				cfg.Languages = arr
			case "exempt_dirs":
				cfg.ExemptDirs = arr
			case "ignore":
				cfg.Ignore = arr
			case "ignore_paths":
				cfg.IgnorePaths = arr
			case "config_files":
				cfg.ConfigFiles = arr
			case "entrypoints":
				cfg.Entrypoints = arr
			case "custom_roots":
				cfg.CustomRoots = arr
			}
		}
	}
	return cfg, problems
}

func badTypeFinding(file string, line int, key, expected string) AnalyzerFinding {
	return AnalyzerFinding{
		Code:    "deadcode.bad-config",
		Level:   "E",
		File:    file,
		Line:    line,
		Message: fmt.Sprintf("invalid value for %q in [deadcode]: expected %s", key, expected),
		Engine:  "DeadcodeV2",
		Verdict: VerdictRefutedWithWitness,
		Ceiling: CeilingC1SoundComplete,
	}
}

func stripTOMLComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(line) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '#' {
			return line[:i]
		}
	}
	return line
}

func unquoteTOMLString(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return "", false
	}
	if s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1], true
	}
	if s[0] == '"' && s[len(s)-1] == '"' {
		u, err := strconv.Unquote(s)
		if err != nil {
			return s[1 : len(s)-1], true
		}
		return u, true
	}
	return "", false
}

func parseTOMLStringArray(s string) ([]string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '[' || s[len(s)-1] != ']' {
		return nil, false
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return []string{}, true
	}
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if quote != 0 {
			cur.WriteByte(c)
			if c == '\\' && quote == '"' && i+1 < len(inner) {
				i++
				cur.WriteByte(inner[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			cur.WriteByte(c)
			continue
		}
		if c == ',' {
			tok := strings.TrimSpace(cur.String())
			cur.Reset()
			if tok == "" {
				continue
			}
			val, ok := unquoteTOMLString(tok)
			if !ok {
				return nil, false
			}
			out = append(out, val)
			continue
		}
		cur.WriteByte(c)
	}
	if quote != 0 {
		return nil, false
	}
	if tail := strings.TrimSpace(cur.String()); tail != "" {
		val, ok := unquoteTOMLString(tail)
		if !ok {
			return nil, false
		}
		out = append(out, val)
	}
	return out, true
}

func matchAnyGlob(relPath string, globs []string) bool {
	norm := filepath.ToSlash(relPath)
	base := path.Base(norm)
	for _, g := range globs {
		gp := filepath.ToSlash(strings.TrimSpace(g))
		if gp == "" {
			continue
		}
		if ok, _ := path.Match(gp, norm); ok {
			return true
		}
		if ok, _ := path.Match(gp, base); ok {
			return true
		}
		if strings.HasSuffix(gp, "/**") {
			pref := strings.TrimSuffix(gp, "/**")
			if norm == pref || strings.HasPrefix(norm, pref+"/") {
				return true
			}
		}
	}
	return false
}

// ResolveGitScopeFiles resolves the set of changed repo-relative files for scope in
// {"full", "working", "staged", "branch"} using safe os/exec without shell interpolation.
// If .git is absent, hostile, or has an unborn HEAD, fullFallback=true is returned cleanly.
func ResolveGitScopeFiles(ctx context.Context, rootDir string, scope string) (changed map[string]bool, headSHA string, fullFallback bool) {
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" || scope == "full" || scope == "all" {
		return nil, readSafeGitHead(rootDir), true
	}

	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, "", true
	}
	gitEntry := filepath.Join(absRoot, ".git")
	st, err := os.Lstat(gitEntry)
	if err != nil || (st.Mode()&os.ModeSymlink != 0) || (!st.IsDir() && !st.Mode().IsRegular()) {
		return nil, "", true
	}
	headSHA = readSafeGitHead(absRoot)
	if headSHA == "" {
		// Unborn repository without an initial commit: fall back cleanly to full scan.
		return nil, "", true
	}

	gitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	baseArgs := []string{
		"-C", absRoot,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.pager=cat",
		"-c", "protocol.allow=never",
		"-c", "core.quotepath=false",
	}

	runGitLines := func(extra ...string) ([]string, error) {
		args := append(append([]string(nil), baseArgs...), extra...)
		cmd := exec.CommandContext(gitCtx, "git", args...)
		cmd.Env = append(os.Environ(), "GIT_WORK_TREE="+absRoot)
		out, err := cmd.Output()
		if err != nil {
			return nil, err
		}
		var files []string
		for _, ln := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			f := strings.TrimSpace(filepath.ToSlash(ln))
			if f != "" {
				files = append(files, f)
			}
		}
		return files, nil
	}

	changed = make(map[string]bool)
	switch scope {
	case "staged":
		lines, err := runGitLines("diff", "--cached", "--name-only", "--diff-filter=ACMR", "HEAD", "--")
		if err != nil {
			return nil, headSHA, true
		}
		for _, f := range lines {
			changed[f] = true
		}
		return changed, headSHA, false

	case "working":
		lines, err := runGitLines("diff", "--name-only", "--diff-filter=ACMR", "HEAD", "--")
		if err != nil {
			return nil, headSHA, true
		}
		for _, f := range lines {
			changed[f] = true
		}
		untracked, err := runGitLines("ls-files", "--others", "--exclude-standard")
		if err == nil {
			for _, f := range untracked {
				changed[f] = true
			}
		}
		return changed, headSHA, false

	case "branch":
		// Try origin/main or main merge-base first; if unavailable, diff HEAD~1 or working+HEAD.
		for _, baseRef := range []string{"origin/main", "main", "master", "HEAD~1"} {
			if lines, err := runGitLines("diff", "--name-only", "--diff-filter=ACMR", baseRef+"...HEAD", "--"); err == nil {
				for _, f := range lines {
					changed[f] = true
				}
				if wLines, wErr := runGitLines("diff", "--name-only", "--diff-filter=ACMR", "HEAD", "--"); wErr == nil {
					for _, f := range wLines {
						changed[f] = true
					}
				}
				if uLines, uErr := runGitLines("ls-files", "--others", "--exclude-standard"); uErr == nil {
					for _, f := range uLines {
						changed[f] = true
					}
				}
				return changed, headSHA, false
			}
		}
		return nil, headSHA, true

	default:
		return nil, headSHA, true
	}
}

func readSafeGitHead(rootDir string) string {
	gitDir := filepath.Join(rootDir, ".git")
	st, err := os.Lstat(gitDir)
	if err != nil {
		return ""
	}
	if st.Mode().IsRegular() && st.Size() < 4096 {
		raw, err := os.ReadFile(gitDir)
		if err != nil || !bytes.HasPrefix(raw, []byte("gitdir: ")) {
			return ""
		}
		tgt := strings.TrimSpace(string(raw[8:]))
		if !filepath.IsAbs(tgt) {
			tgt = filepath.Clean(filepath.Join(rootDir, tgt))
		}
		gitDir = tgt
	}
	headFile := filepath.Join(gitDir, "HEAD")
	hst, err := os.Lstat(headFile)
	if err != nil || !hst.Mode().IsRegular() || hst.Size() > 4096 {
		return ""
	}
	rawHead, err := os.ReadFile(headFile)
	if err != nil {
		return ""
	}
	ref := strings.TrimSpace(string(rawHead))
	if isHexCommit(ref) {
		return ref
	}
	if !strings.HasPrefix(ref, "ref: ") {
		return ""
	}
	refName := strings.TrimSpace(ref[5:])
	if !strings.HasPrefix(refName, "refs/") || strings.Contains(refName, "..") || strings.ContainsRune(refName, 0) {
		return ""
	}
	refPath := filepath.Join(gitDir, filepath.FromSlash(refName))
	if rst, err := os.Lstat(refPath); err == nil && rst.Mode().IsRegular() && rst.Size() < 256 {
		if b, err := os.ReadFile(refPath); err == nil {
			cand := strings.TrimSpace(string(b))
			if isHexCommit(cand) {
				return cand
			}
		}
	}
	packed := filepath.Join(gitDir, "packed-refs")
	if pst, err := os.Lstat(packed); err == nil && pst.Mode().IsRegular() && pst.Size() <= 5<<20 {
		if b, err := os.ReadFile(packed); err == nil {
			for _, ln := range strings.Split(string(b), "\n") {
				parts := strings.Fields(ln)
				if len(parts) == 2 && parts[1] == refName && isHexCommit(parts[0]) {
					return parts[0]
				}
			}
		}
	}
	return ""
}

func isHexCommit(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
