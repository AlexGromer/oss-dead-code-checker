package core_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"codegraph.local/oss/pkg/codegraph/core"
)

func TestLegacyPythonParityAnd18LanguageMatrix(t *testing.T) {
	type langCase struct {
		lang string
		ext  string
		uext string
		decl func(name string, recursive bool) string
		user func(used, commented string) string
		cap  bool
	}

	cases := []langCase{
		{
			lang: "go", ext: "go", uext: "go",
			decl: func(n string, r bool) string {
				if r {
					return "func " + n + "(a int) int { return " + n + "(a - 1) }\n"
				}
				return "func " + n + "(a int) int { return a + 1 }\n"
			},
			user: func(u, c string) string {
				return "package main\nfunc main() { _ = " + u + "(1) }\n// " + c + " only in comment\n"
			},
		},
		{
			lang: "py", ext: "py", uext: "py",
			decl: func(n string, r bool) string {
				if r {
					return "def " + n + "(a):\n    return " + n + "(a - 1)\n"
				}
				return "def " + n + "(a):\n    return a + 1\n"
			},
			user: func(u, c string) string {
				return "from decls import " + u + "\nprint(" + u + "(1))\n# " + c + " only in comment\n"
			},
		},
		{
			lang: "js", ext: "js", uext: "js",
			decl: func(n string, r bool) string {
				if r {
					return "function " + n + "(a) { return " + n + "(a - 1); }\n"
				}
				return "function " + n + "(a) { return a + 1; }\n"
			},
			user: func(u, c string) string {
				return "console.log(" + u + "(1));\n// " + c + " only in comment\n"
			},
		},
		{
			lang: "ts", ext: "ts", uext: "ts",
			decl: func(n string, r bool) string {
				if r {
					return "function " + n + "(a: number): number { return " + n + "(a - 1); }\n"
				}
				return "function " + n + "(a: number): number { return a + 1; }\n"
			},
			user: func(u, c string) string {
				return "console.log(" + u + "(1));\n// " + c + " only in comment\n"
			},
		},
		{
			lang: "rs", ext: "rs", uext: "rs",
			decl: func(n string, r bool) string {
				if r {
					return "fn " + n + "(a: i32) -> i32 { " + n + "(a - 1) }\n"
				}
				return "fn " + n + "(a: i32) -> i32 { a + 1 }\n"
			},
			user: func(u, c string) string {
				return "fn main() { let _ = " + u + "(1); }\n// " + c + " only in comment\n"
			},
		},
		{
			lang: "java", ext: "java", uext: "java", cap: true,
			decl: func(n string, r bool) string {
				fType := "int"
				if r {
					fType = n
				}
				return "class " + n + " {\n  " + fType + " x;\n}\n"
			},
			user: func(u, c string) string {
				return "public class Main {\n  " + u + " v;\n}\n// " + c + " only in comment\n"
			},
		},
		{
			lang: "kt", ext: "kt", uext: "kt",
			decl: func(n string, r bool) string {
				if r {
					return "private fun " + n + "(a: Int): Int {\n  return " + n + "(a - 1)\n}\n"
				}
				return "private fun " + n + "(a: Int): Int {\n  return a + 1\n}\n"
			},
			user: func(u, c string) string {
				return "fun main() {\n  " + u + "(2)\n}\n// " + c + " only in comment\n"
			},
		},
		{
			lang: "c", ext: "c", uext: "c",
			decl: func(n string, r bool) string {
				if r {
					return "static int " + n + "(int a) {\n  return " + n + "(a - 1);\n}\n"
				}
				return "static int " + n + "(int a) {\n  return a + 1;\n}\n"
			},
			user: func(u, c string) string {
				return "int main(void) {\n  return " + u + "(1);\n}\n// " + c + " only in comment\n"
			},
		},
		{
			lang: "cpp", ext: "cpp", uext: "cpp",
			decl: func(n string, r bool) string {
				if r {
					return "static int " + n + "(int a) {\n  return " + n + "(a - 1);\n}\n"
				}
				return "static int " + n + "(int a) {\n  return a + 1;\n}\n"
			},
			user: func(u, c string) string {
				return "int main() {\n  return " + u + "(1);\n}\n// " + c + " only in comment\n"
			},
		},
		{
			lang: "cs", ext: "cs", uext: "cs", cap: true,
			decl: func(n string, r bool) string {
				fType := "int"
				if r {
					fType = n
				}
				return "class " + n + " {\n  " + fType + " x;\n}\n"
			},
			user: func(u, c string) string {
				return "public class Program {\n  " + u + " v;\n}\n// " + c + " only in comment\n"
			},
		},
		{
			lang: "php", ext: "php", uext: "php",
			decl: func(n string, r bool) string {
				if r {
					return "function " + n + "($a) {\n  return " + n + "($a - 1);\n}\n"
				}
				return "function " + n + "($a) {\n  return $a + 1;\n}\n"
			},
			user: func(u, c string) string {
				return "<?php\necho " + u + "(1);\n// " + c + " only in comment\n"
			},
		},
		{
			lang: "rb", ext: "rb", uext: "rb",
			decl: func(n string, r bool) string {
				if r {
					return "def " + n + "(a)\n  " + n + "(a - 1)\nend\n"
				}
				return "def " + n + "(a)\n  a + 1\nend\n"
			},
			user: func(u, c string) string {
				return "puts " + u + "(1)\n# " + c + " only in comment\n"
			},
		},
		{
			lang: "swift", ext: "swift", uext: "swift",
			decl: func(n string, r bool) string {
				if r {
					return "private func " + n + "(_ a: Int) -> Int {\n  return " + n + "(a - 1)\n}\n"
				}
				return "private func " + n + "(_ a: Int) -> Int {\n  return a + 1\n}\n"
			},
			user: func(u, c string) string {
				return "public func main() {\n  _ = " + u + "(1)\n}\n// " + c + " only in comment\n"
			},
		},
		{
			lang: "scala", ext: "scala", uext: "scala",
			decl: func(n string, r bool) string {
				if r {
					return "private def " + n + "(a: Int): Int = {\n  " + n + "(a - 1)\n}\n"
				}
				return "private def " + n + "(a: Int): Int = {\n  a + 1\n}\n"
			},
			user: func(u, c string) string {
				return "object Main extends App {\n  val x = " + u + "(1)\n}\n// " + c + " only in comment\n"
			},
		},
		{
			lang: "dart", ext: "dart", uext: "dart",
			decl: func(n string, r bool) string {
				if r {
					return "int " + n + "(int a) {\n  return " + n + "(a - 1);\n}\n"
				}
				return "int " + n + "(int a) {\n  return a + 1;\n}\n"
			},
			user: func(u, c string) string {
				return "void main() {\n  " + u + "(1);\n}\n// " + c + " only in comment\n"
			},
		},
		{
			lang: "lua", ext: "lua", uext: "lua",
			decl: func(n string, r bool) string {
				if r {
					return "local function " + n + "(a)\n  return " + n + "(a - 1)\nend\n"
				}
				return "local function " + n + "(a)\n  return a + 1\nend\n"
			},
			user: func(u, c string) string {
				return "print(" + u + "(1))\n-- " + c + " only in comment\n"
			},
		},
		{
			lang: "sh", ext: "sh", uext: "sh",
			decl: func(n string, r bool) string {
				if r {
					return n + "() {\n  " + n + "\n}\n"
				}
				return n + "() {\n  echo ok\n}\n"
			},
			user: func(u, c string) string {
				return u + "\n# " + c + " only in comment\n"
			},
		},
	}

	for _, tc := range cases {
		t.Run("lang_"+tc.lang, func(t *testing.T) {
			dir := t.TempDir()
			dead, used, rec, cmt := "deadAlpha", "usedAlpha", "recAlpha", "cmtAlpha"
			if tc.cap {
				dead, used, rec, cmt = "DeadAlpha", "UsedAlpha", "RecAlpha", "CmtAlpha"
			}
			decls := tc.decl(dead, false) + "\n" + tc.decl(used, false) + "\n" + tc.decl(rec, true) + "\n" + tc.decl(cmt, false)
			if tc.lang == "go" {
				decls = "package main\n" + decls
			}
			if err := os.WriteFile(filepath.Join(dir, "decls."+tc.ext), []byte(decls), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "user."+tc.uext), []byte(tc.user(used, cmt)), 0o600); err != nil {
				t.Fatal(err)
			}

			res, err := core.AnalyzeRepository(context.Background(), dir, core.AnalyzeOptions{
				Scope:     "full",
				Languages: []string{tc.lang},
				PublicAPI: "as-private",
			})
			if err != nil {
				t.Fatalf("AnalyzeRepository(%s) failed: %v", tc.lang, err)
			}
			gotDead := make(map[string]bool)
			for _, f := range res.Findings {
				if f.Code == "deadcode.unreferenced-symbol" {
					gotDead[f.Symbol] = true
				}
			}
			for _, want := range []string{dead, rec, cmt} {
				if !gotDead[want] {
					t.Errorf("[%s] expected %q to be flagged dead; got findings=%+v", tc.lang, want, res.Findings)
				}
			}
			if gotDead[used] {
				t.Errorf("[%s] live symbol %q falsely flagged dead!", tc.lang, used)
			}
		})
	}

	// Also verify SQL + YAML/TOML config keys + CSS selectors (completing all 18+ languages).
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "schema.sql"), []byte("CREATE TABLE used_orders (id INT);\nCREATE TABLE dead_archive_tbl (id INT);\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "app_config.yaml"), []byte("active_feature_flag: true\nunread_orphan_setting: 42\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "service.toml"), []byte("used_toml_key = \"ok\"\ndead_toml_key = \"unused\"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "site.css"), []byte(".live-btn { color: green; }\n.dead-btn { color: red; }\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "main.go"), []byte(`package main
func main() {
	_ = "SELECT * FROM used_orders"
	_ = "active_feature_flag used_toml_key live-btn"
}
`), 0o600)

	res, err := core.AnalyzeRepository(context.Background(), dir, core.AnalyzeOptions{
		Scope:     "full",
		PublicAPI: "as-private",
	})
	if err != nil {
		t.Fatal(err)
	}
	flagged := make(map[string]string)
	for _, f := range res.Findings {
		flagged[f.Symbol] = f.Code
	}
	for _, wantDead := range []string{"dead_archive_tbl", "unread_orphan_setting", "dead_toml_key", "dead-btn"} {
		if flagged[wantDead] == "" {
			t.Errorf("expected %q to be flagged dead/unread, got %+v", wantDead, res.Findings)
		}
	}
	for _, wantLive := range []string{"used_orders", "active_feature_flag", "used_toml_key", "live-btn"} {
		if flagged[wantLive] != "" {
			t.Errorf("expected %q to remain alive, got %q", wantLive, flagged[wantLive])
		}
	}
}

func TestDeadcodeTOMLGitScopesM1StubsAndM58Ceiling(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-q", "-b", "main")

	// Base commit with an old dead symbol + dynamic reflection C4 file.
	_ = os.MkdirAll(filepath.Join(dir, "pkg"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "pkg/base.py"), []byte("def old_dead_fn():\n    return 1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "pkg/dyn.py"), []byte("def dyn_target():\n    return 2\n\ndef invoke(obj, name):\n    return getattr(obj, name)()\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, ".deadcode.toml"), []byte(`[deadcode]
tests_count = false
docs_count = false
function_level = "E"
function_level_dirs = ["pkg"]
ignore = ["ignored_glob_*"]
custom_roots = ["custom_entry_fn"]
max_file_bytes = 500000
`), 0o600)
	runGit("add", "-A")
	runGit("commit", "-q", "-m", "initial")

	// Stage a new file with: dead fn (should be E due to function_level="E"), stub fn (M1), custom root, ignored fn, inline-ignored fn.
	_ = os.WriteFile(filepath.Join(dir, "pkg/new_mod.py"), []byte(`def newly_added_dead():
    return 42

def stub_not_ready():
    raise NotImplementedError("pending")

def custom_entry_fn():
    return helper_called_by_custom()

def helper_called_by_custom():
    return 7

def ignored_glob_callback():
    return 8

# deadcode: ignore
def inline_ignored_fn():
    return 9
`), 0o600)
	runGit("add", "pkg/new_mod.py")

	// Also create an unstaged working-tree file.
	_ = os.WriteFile(filepath.Join(dir, "pkg/unstaged.py"), []byte("def unstaged_dead_fn():\n    return 99\n"), 0o600)

	// 1. Staged scope: sees newly_added_dead + stub_not_ready, ignores old_dead_fn and unstaged_dead_fn!
	stagedRes, err := core.AnalyzeRepository(context.Background(), dir, core.AnalyzeOptions{Scope: "staged"})
	if err != nil {
		t.Fatal(err)
	}
	bySym := make(map[string]core.AnalyzerFinding)
	for _, f := range stagedRes.Findings {
		bySym[f.Symbol] = f
	}
	if f, ok := bySym["newly_added_dead"]; !ok || f.Level != "E" {
		t.Fatalf("expected newly_added_dead with Level=E in staged scope, got %+v", bySym)
	}
	if _, ok := bySym["stub_not_ready"]; !ok {
		t.Fatalf("expected M1 stub-function finding on stub_not_ready, got %+v", bySym)
	}
	for _, mustNotFlag := range []string{"old_dead_fn", "unstaged_dead_fn", "custom_entry_fn", "helper_called_by_custom", "ignored_glob_callback", "inline_ignored_fn"} {
		if _, bad := bySym[mustNotFlag]; bad {
			t.Fatalf("symbol %q must NOT be flagged in staged scope: %+v", mustNotFlag, bySym[mustNotFlag])
		}
	}

	// 2. Working scope: picks up unstaged_dead_fn too!
	workRes, err := core.AnalyzeRepository(context.Background(), dir, core.AnalyzeOptions{Scope: "working"})
	if err != nil {
		t.Fatal(err)
	}
	foundUnstaged := false
	for _, f := range workRes.Findings {
		if f.Symbol == "unstaged_dead_fn" {
			foundUnstaged = true
		}
	}
	if !foundUnstaged {
		t.Fatalf("working scope missed unstaged_dead_fn: %+v", workRes.Findings)
	}

	// 3. Full scope: verify M58 C4_OUT_OF_MODEL marks dyn_target as UNKNOWN_BOUNDED (not false E dead code!).
	fullRes, err := core.AnalyzeRepository(context.Background(), dir, core.AnalyzeOptions{Scope: "full"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fullRes.Findings {
		if f.Symbol == "dyn_target" && f.Code == "deadcode.unreferenced-symbol" {
			t.Fatalf("C4_OUT_OF_MODEL file with getattr() must not emit false deadcode.unreferenced-symbol: %+v", f)
		}
	}
	foundC4Node := false
	for _, n := range fullRes.Nodes {
		if n.Name == "dyn_target" && n.Ceiling == core.CeilingC4OutOfModel && n.Verdict == core.VerdictUnknownBounded {
			foundC4Node = true
		}
	}
	if !foundC4Node {
		t.Fatal("expected dyn_target node to carry Ceiling=C4_OUT_OF_MODEL and Verdict=UNKNOWN_BOUNDED")
	}

	// 4. Unknown key in .deadcode.toml emits deadcode.bad-config Level=E.
	_, probs := core.ParseDeadcodeTOMLBytes(".deadcode.toml", []byte("[deadcode]\nbogus_key = true\n"))
	if len(probs) != 1 || probs[0].Code != "deadcode.bad-config" || probs[0].Level != "E" {
		t.Fatalf("expected unknown TOML key to emit E deadcode.bad-config, got %+v", probs)
	}
}

func FuzzParseDeadcodeTOML(f *testing.F) {
	f.Add([]byte("[deadcode]\nenabled = true\nlanguages = [\"go\", \"py\"]\nmax_file_bytes = 1048576\n"))
	f.Add([]byte("[deadcode]\nunknown = 123\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		_, _ = core.ParseDeadcodeTOMLBytes(".deadcode.toml", data)
	})
}

func FuzzScrubDLPText(f *testing.F) {
	f.Add("Authorization: Bearer secret123456\nsafe=ok\n")
	f.Add("api_key=\"sk-abcdef1234\"\n")
	f.Add("00sk-abcdef1234\ntask-abcdef1234\n")
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 64*1024 {
			return
		}
		out, _ := core.ScrubDLPText(input)
		out2, red2 := core.ScrubDLPText(out)
		if out2 != out || red2 {
			t.Fatalf("ScrubDLPText not idempotent: out=%q out2=%q red2=%v", out, out2, red2)
		}
		outInj, redInj := core.ScrubDLPText(input + " sk-fuzztok987654 ")
		if !redInj || strings.Contains(outInj, "sk-fuzztok987654") {
			t.Fatalf("word-bounded sk- canary leaked past ScrubDLPText: %q", outInj)
		}
	})
}
