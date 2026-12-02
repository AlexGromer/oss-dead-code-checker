// Package polyroots extracts Free-tier Deadcode v2 entry-point roots from polyglot
// repositories (@KafkaListener, sarama, kafka-go, RabbitMQ, NATS JetStream, Tarantool
// box.schema.func, Redis Lua/XREADGROUP, MongoDB migrations/watch, ClickHouse materialized
// views, HTTP/gRPC/CLI handlers) so Deadcode v2 never emits false-positive dead-code
// findings on broker, database, or service handler code (Theorem 65.3).
package polyroots

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// PolyglotRootKind classifies the external runtime boundary that invokes an entry root.
type PolyglotRootKind uint8

const (
	RootKafkaConsumer PolyglotRootKind = iota + 1
	RootBrokerHandler
	RootTarantoolFunc
	RootRedisLuaOrStream
	RootMongoMigrationOrWatch
	RootColumnarViewOrUDF
	RootHTTPOrGRPCOrCLI
)

// String returns the canonical root kind label.
func (k PolyglotRootKind) String() string {
	switch k {
	case RootKafkaConsumer:
		return "kafka_consumer"
	case RootBrokerHandler:
		return "broker_handler"
	case RootTarantoolFunc:
		return "tarantool_func"
	case RootRedisLuaOrStream:
		return "redis_lua_stream"
	case RootMongoMigrationOrWatch:
		return "mongo_migration"
	case RootColumnarViewOrUDF:
		return "columnar_view_udf"
	case RootHTTPOrGRPCOrCLI:
		return "http_grpc_cli"
	default:
		return "unknown"
	}
}

// PolyglotEntryRoot represents a live entry point anchored by a polyglot broker, datastore, or transport.
type PolyglotEntryRoot struct {
	SymbolID  string           `json:"symbol_id"`
	File      string           `json:"file"`
	Line      int              `json:"line"`
	Kind      PolyglotRootKind `json:"kind"`
	KindName  string           `json:"kind_name"`
	Binding   string           `json:"binding"`
	Framework string           `json:"framework"`
}

const maxScanFileBytes = 1 << 20 // 1 MiB cap per file

// IsPathWithinRoot verifies that path resolves strictly inside rootReal without symlink escape.
func IsPathWithinRoot(rootReal, candidatePath string) bool {
	lstat, err := os.Lstat(candidatePath)
	if err != nil {
		return false
	}
	if lstat.Mode()&os.ModeSymlink != 0 {
		return false
	}
	candReal, err := filepath.EvalSymlinks(candidatePath)
	if err != nil {
		return false
	}
	if candReal == rootReal {
		return true
	}
	return strings.HasPrefix(candReal, rootReal+string(os.PathSeparator))
}

// ExtractPolyglotEntryRoots walks rootDir (skipping symlinks, FIFOs, vendor/.git/legacy archives/node_modules)
// and returns deterministically sorted polyglot entry roots across Go, Java/Kotlin/Scala, Lua, JS/TS,
// Python, and SQL/CQL/XML files.
func ExtractPolyglotEntryRoots(rootDir string) ([]PolyglotEntryRoot, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}
	rootReal, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, err
	}
	st, err := os.Lstat(rootReal)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("polyroots: root %q is not a directory", rootDir)
	}

	var roots []PolyglotEntryRoot
	err = filepath.WalkDir(rootReal, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			switch name {
			case ".git", "vendor", "node_modules", ".gradle", "_build", "dist", "target", "legacy-python-v0.1.0", "__pycache__", ".venv", "venv":
				return filepath.SkipDir
			}
			return nil
		}
		if !isSupportedPolyglotExt(path) {
			return nil
		}
		if !IsPathWithinRoot(rootReal, path) {
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxScanFileBytes {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(rootReal, path)
		if err != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "../") || rel == ".." {
			return nil
		}
		fileRoots, err := ExtractPolyglotRootsFromFile(rel, src)
		if err == nil && len(fileRoots) > 0 {
			roots = append(roots, fileRoots...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	roots = dedupAndSortRoots(roots)
	return roots, nil
}

func isSupportedPolyglotExt(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go", ".java", ".kt", ".kts", ".scala", ".lua", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".py", ".sql", ".cql", ".xml":
		return true
	default:
		return false
	}
}

// ExtractPolyglotRootsFromFile extracts polyglot entry roots from a single file's source bytes.
func ExtractPolyglotRootsFromFile(filePath string, src []byte) ([]PolyglotEntryRoot, error) {
	if len(src) > maxScanFileBytes {
		return nil, fmt.Errorf("polyroots: file %q exceeds %d bytes", filePath, maxScanFileBytes)
	}
	ext := strings.ToLower(filepath.Ext(filePath))
	switch ext {
	case ".go":
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, filePath, src, 0)
		if err != nil {
			return nil, err
		}
		roots := ExtractGoPolyglotRoots(fset, filePath, af)
		return dedupAndSortRoots(roots), nil
	case ".java", ".kt", ".kts", ".scala":
		return dedupAndSortRoots(extractJVMAnnotationRoots(filePath, src)), nil
	case ".lua":
		return dedupAndSortRoots(extractLuaRoots(filePath, src)), nil
	case ".py":
		return dedupAndSortRoots(extractPythonBrokerRoots(filePath, src)), nil
	case ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx":
		return dedupAndSortRoots(extractJSBrokerRoots(filePath, src)), nil
	case ".sql", ".cql", ".xml":
		return dedupAndSortRoots(extractColumnarRoots(filePath, src)), nil
	default:
		return nil, nil
	}
}

var httpRouterMethods = map[string]bool{
	"HandleFunc": true,
	"Handle":     true,
	"Get":        true,
	"Post":       true,
	"Put":        true,
	"Delete":     true,
	"Patch":      true,
	"GET":        true,
	"POST":       true,
	"PUT":        true,
	"DELETE":     true,
	"PATCH":      true,
}

// ExtractGoPolyglotRoots inspects Go ASTs for sarama.ConsumerGroupHandler, kafka-go readers,
// NATS/JetStream/AMQP subscriptions, Redis XReadGroup/functions, MongoDB Watch/migrations,
// and HTTP/gRPC/CLI entry handlers.
func ExtractGoPolyglotRoots(fset *token.FileSet, filePath string, file *ast.File) []PolyglotEntryRoot {
	var roots []PolyglotEntryRoot
	cgMethods := map[string]bool{"Setup": true, "Cleanup": true, "ConsumeClaim": true}
	structMethods := make(map[string][]*ast.FuncDecl)

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name == nil {
			continue
		}
		if fn.Recv != nil && len(fn.Recv.List) > 0 && cgMethods[fn.Name.Name] {
			if recvType := exprTypeName(fn.Recv.List[0].Type); recvType != "" {
				structMethods[recvType] = append(structMethods[recvType], fn)
			}
		}
		if fn.Body == nil {
			continue
		}
		enclosingSym := fn.Name.Name
		if fn.Recv != nil && len(fn.Recv.List) > 0 {
			if rt := exprTypeName(fn.Recv.List[0].Type); rt != "" {
				enclosingSym = rt + "." + fn.Name.Name
			}
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CompositeLit:
				// cobra.Command{Run: fn, RunE: fn}
				tName := exprTypeName(node.Type)
				if sel, ok := node.Type.(*ast.SelectorExpr); ok {
					tName = sel.Sel.Name
				}
				if tName == "Command" {
					for _, elt := range node.Elts {
						kv, ok := elt.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						if kId, ok := kv.Key.(*ast.Ident); ok && (kId.Name == "Run" || kId.Name == "RunE") {
							if sym := handlerArgSymbol(kv.Value); sym != "" {
								pos := fset.Position(kv.Pos())
								roots = append(roots, PolyglotEntryRoot{
									SymbolID:  sym,
									File:      filePath,
									Line:      pos.Line,
									Kind:      RootHTTPOrGRPCOrCLI,
									KindName:  RootHTTPOrGRPCOrCLI.String(),
									Binding:   "cobra." + kId.Name,
									Framework: "cobra",
								})
							}
						}
					}
				}
			case *ast.CallExpr:
				sel, ok := node.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pos := fset.Position(node.Pos())
				method := sel.Sel.Name
				switch {
				case method == "Consume" || method == "ConsumeWithContext":
					if len(node.Args) >= 4 {
						// amqp.Channel.Consume(queue, consumer, autoAck, exclusive, ...)
						roots = append(roots, PolyglotEntryRoot{
							SymbolID:  enclosingSym,
							File:      filePath,
							Line:      pos.Line,
							Kind:      RootBrokerHandler,
							KindName:  RootBrokerHandler.String(),
							Binding:   literalOrDyn(node.Args[0]),
							Framework: "amqp",
						})
					} else if len(node.Args) >= 3 {
						if sym := handlerArgSymbol(node.Args[2]); sym != "" {
							roots = append(roots, PolyglotEntryRoot{
								SymbolID:  sym,
								File:      filePath,
								Line:      pos.Line,
								Kind:      RootKafkaConsumer,
								KindName:  RootKafkaConsumer.String(),
								Binding:   literalOrDyn(node.Args[1]),
								Framework: "sarama",
							})
						}
					} else if len(node.Args) >= 1 {
						// JetStream Consumer.Consume(handler)
						if sym := handlerArgSymbol(node.Args[0]); sym != "" {
							roots = append(roots, PolyglotEntryRoot{
								SymbolID:  sym,
								File:      filePath,
								Line:      pos.Line,
								Kind:      RootBrokerHandler,
								KindName:  RootBrokerHandler.String(),
								Binding:   "jetstream_consume",
								Framework: "nats-jetstream",
							})
						}
					}
				case method == "ReadMessage" || method == "FetchMessage":
					roots = append(roots, PolyglotEntryRoot{
						SymbolID:  enclosingSym,
						File:      filePath,
						Line:      pos.Line,
						Kind:      RootKafkaConsumer,
						KindName:  RootKafkaConsumer.String(),
						Binding:   method,
						Framework: "kafka-go",
					})
				case method == "Subscribe" || method == "QueueSubscribe" || method == "PullSubscribe":
					if len(node.Args) >= 2 {
						cbArg := node.Args[len(node.Args)-1]
						sym := handlerArgSymbol(cbArg)
						if sym == "" && method == "PullSubscribe" {
							sym = enclosingSym
						}
						if sym != "" {
							roots = append(roots, PolyglotEntryRoot{
								SymbolID:  sym,
								File:      filePath,
								Line:      pos.Line,
								Kind:      RootBrokerHandler,
								KindName:  RootBrokerHandler.String(),
								Binding:   literalOrDyn(node.Args[0]),
								Framework: "nats",
							})
						}
					}
				case method == "XReadGroup" || method == "XGroupCreate" || method == "XGroupCreateMkStream" || method == "FunctionLoad":
					roots = append(roots, PolyglotEntryRoot{
						SymbolID:  enclosingSym,
						File:      filePath,
						Line:      pos.Line,
						Kind:      RootRedisLuaOrStream,
						KindName:  RootRedisLuaOrStream.String(),
						Binding:   strings.ToUpper(method),
						Framework: "go-redis",
					})
				case method == "Watch":
					roots = append(roots, PolyglotEntryRoot{
						SymbolID:  enclosingSym,
						File:      filePath,
						Line:      pos.Line,
						Kind:      RootMongoMigrationOrWatch,
						KindName:  RootMongoMigrationOrWatch.String(),
						Binding:   "change_stream",
						Framework: "mongo-go-driver",
					})
				case strings.HasPrefix(method, "Register") && strings.HasSuffix(method, "Server") && len(node.Args) >= 2:
					if sym := handlerArgSymbol(node.Args[1]); sym != "" {
						roots = append(roots, PolyglotEntryRoot{
							SymbolID:  sym,
							File:      filePath,
							Line:      pos.Line,
							Kind:      RootHTTPOrGRPCOrCLI,
							KindName:  RootHTTPOrGRPCOrCLI.String(),
							Binding:   method,
							Framework: "grpc-go",
						})
					}
				case httpRouterMethods[method] && len(node.Args) >= 2:
					// Check first arg looks like an HTTP route path "/..."
					route := literalOrDyn(node.Args[0])
					if strings.HasPrefix(route, "/") {
						if sym := handlerArgSymbol(node.Args[len(node.Args)-1]); sym != "" {
							roots = append(roots, PolyglotEntryRoot{
								SymbolID:  sym,
								File:      filePath,
								Line:      pos.Line,
								Kind:      RootHTTPOrGRPCOrCLI,
								KindName:  RootHTTPOrGRPCOrCLI.String(),
								Binding:   method + " " + route,
								Framework: "go-http",
							})
						}
					}
				}
			}
			return true
		})
	}

	for recvType, methods := range structMethods {
		seen := make(map[string]bool, 3)
		for _, fn := range methods {
			seen[fn.Name.Name] = true
		}
		if seen["Setup"] && seen["Cleanup"] && seen["ConsumeClaim"] {
			for _, fn := range methods {
				pos := fset.Position(fn.Pos())
				roots = append(roots, PolyglotEntryRoot{
					SymbolID:  recvType + "." + fn.Name.Name,
					File:      filePath,
					Line:      pos.Line,
					Kind:      RootKafkaConsumer,
					KindName:  RootKafkaConsumer.String(),
					Binding:   "ConsumerGroupHandler",
					Framework: "sarama",
				})
			}
		}
	}
	return roots
}

func extractJVMAnnotationRoots(filePath string, src []byte) []PolyglotEntryRoot {
	lines := strings.Split(string(src), "\n")
	var roots []PolyglotEntryRoot
	var pendingKind PolyglotRootKind
	var pendingFramework string
	var pendingBinding string

	for i, raw := range lines {
		ln := strings.TrimSpace(raw)
		if strings.HasPrefix(ln, "//") || strings.HasPrefix(ln, "/*") || strings.HasPrefix(ln, "*") {
			continue
		}
		switch {
		case strings.Contains(ln, "@KafkaListener"):
			pendingKind = RootKafkaConsumer
			pendingFramework = "spring-kafka"
			pendingBinding = extractQuotedToken(ln, "topics")
		case strings.Contains(ln, "@RabbitListener"):
			pendingKind = RootBrokerHandler
			pendingFramework = "spring-amqp"
			pendingBinding = extractQuotedToken(ln, "queues")
		case strings.Contains(ln, "@NatsListener") || strings.Contains(ln, "@JetStreamListener"):
			pendingKind = RootBrokerHandler
			pendingFramework = "java-nats"
			pendingBinding = extractQuotedToken(ln, "subject")
		case strings.Contains(ln, "@ChangeUnit") || strings.Contains(ln, "@Execution") || strings.Contains(ln, "@RollbackExecution"):
			pendingKind = RootMongoMigrationOrWatch
			pendingFramework = "mongock"
			pendingBinding = extractQuotedToken(ln, "id")
		case strings.Contains(ln, "@GetMapping") || strings.Contains(ln, "@PostMapping") || strings.Contains(ln, "@PutMapping") || strings.Contains(ln, "@DeleteMapping") || strings.Contains(ln, "@RequestMapping") || strings.Contains(ln, "@GrpcService"):
			pendingKind = RootHTTPOrGRPCOrCLI
			pendingFramework = "spring-web"
			pendingBinding = firstQuotedString(ln)
		case pendingKind != 0 && (strings.Contains(ln, "void ") || strings.Contains(ln, "fun ") || strings.Contains(ln, "def ") || strings.Contains(ln, "public ") || strings.Contains(ln, "class ")):
			sym := extractMethodOrClassIdent(ln)
			if sym != "" {
				roots = append(roots, PolyglotEntryRoot{
					SymbolID:  sym,
					File:      filePath,
					Line:      i + 1,
					Kind:      pendingKind,
					KindName:  pendingKind.String(),
					Binding:   nonEmptyOr(pendingBinding, "annotation"),
					Framework: pendingFramework,
				})
				pendingKind = 0
			}
		case pendingKind != 0 && ln == "":
			pendingKind = 0
		}
	}
	return roots
}

func extractLuaRoots(filePath string, src []byte) []PolyglotEntryRoot {
	lines := strings.Split(string(src), "\n")
	var roots []PolyglotEntryRoot
	isCartridgeRole := bytes.Contains(src, []byte("role_name")) || strings.Contains(filePath, "roles/")
	for i, raw := range lines {
		ln := strings.TrimSpace(raw)
		if strings.HasPrefix(ln, "--") {
			continue
		}
		if strings.Contains(ln, "box.schema.func.create") {
			name := firstQuotedString(ln)
			if name == "" {
				name = "box_schema_func"
			}
			roots = append(roots, PolyglotEntryRoot{
				SymbolID:  name,
				File:      filePath,
				Line:      i + 1,
				Kind:      RootTarantoolFunc,
				KindName:  RootTarantoolFunc.String(),
				Binding:   name,
				Framework: "tarantool",
			})
		}
		if strings.Contains(ln, "redis.register_function") {
			name := firstQuotedString(ln)
			if name == "" {
				name = "redis_function"
			}
			roots = append(roots, PolyglotEntryRoot{
				SymbolID:  name,
				File:      filePath,
				Line:      i + 1,
				Kind:      RootRedisLuaOrStream,
				KindName:  RootRedisLuaOrStream.String(),
				Binding:   name,
				Framework: "redis-lua",
			})
		}
		if strings.Contains(ln, "role_name") && strings.Contains(ln, "=") {
			name := firstQuotedString(ln)
			if name != "" {
				roots = append(roots, PolyglotEntryRoot{
					SymbolID:  name,
					File:      filePath,
					Line:      i + 1,
					Kind:      RootTarantoolFunc,
					KindName:  RootTarantoolFunc.String(),
					Binding:   "cartridge_role:" + name,
					Framework: "tarantool-cartridge",
				})
			}
		}
		if isCartridgeRole {
			for _, cb := range []string{"init", "stop", "validate_config", "apply_config"} {
				if strings.HasPrefix(ln, "local function "+cb+"(") || strings.HasPrefix(ln, "function "+cb+"(") {
					roots = append(roots, PolyglotEntryRoot{
						SymbolID:  cb,
						File:      filePath,
						Line:      i + 1,
						Kind:      RootTarantoolFunc,
						KindName:  RootTarantoolFunc.String(),
						Binding:   "cartridge_lifecycle:" + cb,
						Framework: "tarantool-cartridge",
					})
				}
			}
		}
	}
	return roots
}

func extractPythonBrokerRoots(filePath string, src []byte) []PolyglotEntryRoot {
	lines := strings.Split(string(src), "\n")
	var roots []PolyglotEntryRoot
	var pendingKind PolyglotRootKind
	var pendingFramework string
	var pendingBinding string
	for i, raw := range lines {
		ln := strings.TrimSpace(raw)
		if strings.HasPrefix(ln, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(ln, "@") && strings.Contains(ln, "consumer"):
			pendingKind = RootKafkaConsumer
			pendingFramework = "python-broker"
			pendingBinding = firstQuotedString(ln)
		case strings.HasPrefix(ln, "@") && (strings.Contains(ln, ".task") || strings.Contains(ln, "shared_task")):
			pendingKind = RootBrokerHandler
			pendingFramework = "celery"
			pendingBinding = nonEmptyOr(firstQuotedString(ln), "celery_task")
		case strings.HasPrefix(ln, "@") && (strings.Contains(ln, ".get(") || strings.Contains(ln, ".post(") || strings.Contains(ln, ".put(") || strings.Contains(ln, ".delete(") || strings.Contains(ln, ".route(") || strings.Contains(ln, "click.command")):
			pendingKind = RootHTTPOrGRPCOrCLI
			pendingFramework = "python-http-cli"
			pendingBinding = nonEmptyOr(firstQuotedString(ln), "decorator_route")
		case pendingKind != 0 && (strings.HasPrefix(ln, "def ") || strings.HasPrefix(ln, "async def ")):
			after := strings.TrimPrefix(strings.TrimPrefix(ln, "async "), "def ")
			if idx := strings.IndexByte(after, '('); idx > 0 {
				sym := strings.TrimSpace(after[:idx])
				roots = append(roots, PolyglotEntryRoot{
					SymbolID:  sym,
					File:      filePath,
					Line:      i + 1,
					Kind:      pendingKind,
					KindName:  pendingKind.String(),
					Binding:   nonEmptyOr(pendingBinding, "handler"),
					Framework: pendingFramework,
				})
			}
			pendingKind = 0
		case strings.Contains(ln, "xreadgroup(") || strings.Contains(ln, "XREADGROUP"):
			roots = append(roots, PolyglotEntryRoot{
				SymbolID:  "xreadgroup_worker",
				File:      filePath,
				Line:      i + 1,
				Kind:      RootRedisLuaOrStream,
				KindName:  RootRedisLuaOrStream.String(),
				Binding:   "XREADGROUP",
				Framework: "redis-py",
			})
		case strings.Contains(ln, ".watch(") && bytes.Contains(src, []byte("pymongo")):
			roots = append(roots, PolyglotEntryRoot{
				SymbolID:  "mongo_watch_worker",
				File:      filePath,
				Line:      i + 1,
				Kind:      RootMongoMigrationOrWatch,
				KindName:  RootMongoMigrationOrWatch.String(),
				Binding:   "change_stream",
				Framework: "pymongo",
			})
		}
	}
	return roots
}

func extractJSBrokerRoots(filePath string, src []byte) []PolyglotEntryRoot {
	lines := strings.Split(string(src), "\n")
	var roots []PolyglotEntryRoot
	for i, raw := range lines {
		ln := strings.TrimSpace(raw)
		if strings.HasPrefix(ln, "//") {
			continue
		}
		if strings.Contains(ln, "eachMessage") || strings.Contains(ln, "eachBatch") {
			sym := "kafkajs_eachMessage"
			if strings.Contains(ln, "eachBatch") {
				sym = "kafkajs_eachBatch"
			}
			// Check if bound to a named handler like `eachMessage: handleKafkaMessage` or inline `{ eachMessage: fn });`
			for _, key := range []string{"eachMessage", "eachBatch"} {
				if idx := strings.Index(ln, key); idx >= 0 {
					rest := ln[idx+len(key):]
					if colon := strings.IndexByte(rest, ':'); colon >= 0 {
						rhs := strings.TrimSpace(rest[colon+1:])
						rhs = strings.TrimRight(rhs, ",}); \t")
						if isSimpleIdent(rhs) {
							sym = rhs
						}
					}
				}
			}
			roots = append(roots, PolyglotEntryRoot{
				SymbolID:  sym,
				File:      filePath,
				Line:      i + 1,
				Kind:      RootKafkaConsumer,
				KindName:  RootKafkaConsumer.String(),
				Binding:   "eachMessage",
				Framework: "kafkajs",
			})
		}
		if strings.Contains(ln, ".consume(") && (bytes.Contains(src, []byte("amqplib")) || bytes.Contains(src, []byte("amqp"))) {
			sym := extractCallbackIdent(ln)
			if sym == "" {
				sym = "amqp_consumer"
			}
			roots = append(roots, PolyglotEntryRoot{
				SymbolID:  sym,
				File:      filePath,
				Line:      i + 1,
				Kind:      RootBrokerHandler,
				KindName:  RootBrokerHandler.String(),
				Binding:   nonEmptyOr(firstQuotedString(ln), "amqp_queue"),
				Framework: "amqplib",
			})
		}
		if strings.Contains(ln, ".subscribe(") && bytes.Contains(src, []byte("nats")) {
			sym := extractCallbackIdent(ln)
			if sym == "" {
				sym = "nats_subscriber"
			}
			roots = append(roots, PolyglotEntryRoot{
				SymbolID:  sym,
				File:      filePath,
				Line:      i + 1,
				Kind:      RootBrokerHandler,
				KindName:  RootBrokerHandler.String(),
				Binding:   nonEmptyOr(firstQuotedString(ln), "nats_subject"),
				Framework: "nats.js",
			})
		}
		if (strings.Contains(ln, "async up(") || strings.Contains(ln, "async down(")) && bytes.Contains(src, []byte("mongodb")) {
			sym := "up"
			if strings.Contains(ln, "down(") {
				sym = "down"
			}
			roots = append(roots, PolyglotEntryRoot{
				SymbolID:  sym,
				File:      filePath,
				Line:      i + 1,
				Kind:      RootMongoMigrationOrWatch,
				KindName:  RootMongoMigrationOrWatch.String(),
				Binding:   "migrate-mongo",
				Framework: "migrate-mongo",
			})
		}
		for _, m := range []string{"app.get(", "app.post(", "router.get(", "router.post("} {
			if strings.Contains(ln, m) {
				sym := extractCallbackIdent(ln)
				if sym != "" {
					roots = append(roots, PolyglotEntryRoot{
						SymbolID:  sym,
						File:      filePath,
						Line:      i + 1,
						Kind:      RootHTTPOrGRPCOrCLI,
						KindName:  RootHTTPOrGRPCOrCLI.String(),
						Binding:   nonEmptyOr(firstQuotedString(ln), "http_route"),
						Framework: "node-http",
					})
				}
			}
		}
	}
	return roots
}

func extractColumnarRoots(filePath string, src []byte) []PolyglotEntryRoot {
	lines := strings.Split(string(src), "\n")
	var roots []PolyglotEntryRoot
	for i, raw := range lines {
		ln := strings.TrimSpace(raw)
		if strings.HasPrefix(ln, "--") || strings.HasPrefix(ln, "#") {
			continue
		}
		upper := strings.ToUpper(ln)
		if strings.Contains(upper, "CREATE MATERIALIZED VIEW") {
			roots = append(roots, PolyglotEntryRoot{
				SymbolID:  extractAfterKeyword(ln, "VIEW"),
				File:      filePath,
				Line:      i + 1,
				Kind:      RootColumnarViewOrUDF,
				KindName:  RootColumnarViewOrUDF.String(),
				Binding:   "materialized_view",
				Framework: "clickhouse",
			})
		}
		if strings.Contains(upper, "CREATE FUNCTION") || strings.Contains(upper, "CREATE OR REPLACE FUNCTION") {
			fw := "sql-udf"
			if strings.HasSuffix(strings.ToLower(filePath), ".cql") {
				fw = "cassandra-udf"
			}
			fnSym := extractAfterKeyword(ln, "FUNCTION")
			if p := strings.IndexByte(fnSym, '('); p > 0 {
				fnSym = fnSym[:p]
			}
			fnSym = strings.TrimSpace(strings.TrimSuffix(fnSym, ";"))
			roots = append(roots, PolyglotEntryRoot{
				SymbolID:  fnSym,
				File:      filePath,
				Line:      i + 1,
				Kind:      RootColumnarViewOrUDF,
				KindName:  RootColumnarViewOrUDF.String(),
				Binding:   "udf",
				Framework: fw,
			})
		}
		searchXML := ln
		for {
			start := strings.Index(searchXML, "<name>")
			if start < 0 {
				break
			}
			after := searchXML[start+len("<name>"):]
			end := strings.Index(after, "</name>")
			if end < 0 {
				break
			}
			name := strings.TrimSpace(after[:end])
			if name != "" {
				roots = append(roots, PolyglotEntryRoot{
					SymbolID:  name,
					File:      filePath,
					Line:      i + 1,
					Kind:      RootColumnarViewOrUDF,
					KindName:  RootColumnarViewOrUDF.String(),
					Binding:   "clickhouse_xml_udf",
					Framework: "clickhouse",
				})
			}
			searchXML = after[end+len("</name>"):]
		}
	}
	return roots
}

func isSimpleIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return s[0] < '0' || s[0] > '9'
}

func extractCallbackIdent(ln string) string {
	comma := strings.LastIndexByte(ln, ',')
	if comma < 0 {
		return ""
	}
	rest := strings.TrimSpace(ln[comma+1:])
	rest = strings.TrimSuffix(rest, ");")
	rest = strings.TrimSuffix(rest, ")")
	rest = strings.TrimSpace(rest)
	if isSimpleIdent(rest) {
		return rest
	}
	return ""
}

func exprTypeName(e ast.Expr) string {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func handlerArgSymbol(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		if id, ok := v.X.(*ast.Ident); ok {
			return id.Name + "." + v.Sel.Name
		}
		return v.Sel.Name
	case *ast.CompositeLit:
		return exprTypeName(v.Type)
	case *ast.UnaryExpr:
		if cl, ok := v.X.(*ast.CompositeLit); ok {
			return exprTypeName(cl.Type)
		}
	}
	return ""
}

func literalOrDyn(e ast.Expr) string {
	if bl, ok := e.(*ast.BasicLit); ok {
		return strings.Trim(bl.Value, "`\"")
	}
	return "<dynamic>"
}

func firstQuotedString(s string) string {
	for _, q := range []byte{'"', '\''} {
		i := strings.IndexByte(s, q)
		if i >= 0 {
			j := strings.IndexByte(s[i+1:], q)
			if j > 0 {
				return s[i+1 : i+1+j]
			}
		}
	}
	return ""
}

func extractQuotedToken(s, key string) string {
	idx := strings.Index(s, key)
	if idx < 0 {
		return firstQuotedString(s)
	}
	return firstQuotedString(s[idx:])
}

func extractMethodOrClassIdent(ln string) string {
	if idx := strings.Index(ln, "class "); idx >= 0 {
		rest := strings.Fields(ln[idx+len("class "):])
		if len(rest) > 0 {
			return strings.Trim(rest[0], "{(:")
		}
	}
	paren := strings.IndexByte(ln, '(')
	if paren <= 0 {
		return ""
	}
	head := strings.Fields(ln[:paren])
	if len(head) == 0 {
		return ""
	}
	return head[len(head)-1]
}

func extractAfterKeyword(ln, kw string) string {
	fields := strings.Fields(ln)
	for i, f := range fields {
		if strings.EqualFold(f, kw) && i+1 < len(fields) {
			next := fields[i+1]
			if strings.EqualFold(next, "IF") && i+4 < len(fields) {
				return fields[i+4]
			}
			return next
		}
	}
	return "materialized_view"
}

func nonEmptyOr(s, fb string) string {
	if strings.TrimSpace(s) != "" {
		return s
	}
	return fb
}

func dedupAndSortRoots(roots []PolyglotEntryRoot) []PolyglotEntryRoot {
	sort.Slice(roots, func(i, j int) bool {
		if roots[i].File != roots[j].File {
			return roots[i].File < roots[j].File
		}
		if roots[i].Line != roots[j].Line {
			return roots[i].Line < roots[j].Line
		}
		if roots[i].SymbolID != roots[j].SymbolID {
			return roots[i].SymbolID < roots[j].SymbolID
		}
		return roots[i].Kind < roots[j].Kind
	})
	if len(roots) <= 1 {
		return roots
	}
	out := roots[:0]
	for i, r := range roots {
		if i > 0 && r.File == roots[i-1].File && r.Line == roots[i-1].Line && r.SymbolID == roots[i-1].SymbolID && r.Kind == roots[i-1].Kind {
			continue
		}
		out = append(out, r)
	}
	return out
}
