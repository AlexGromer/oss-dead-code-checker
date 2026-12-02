package polyroots_test

import (
	"os"
	"path/filepath"
	"sync"
	"testing"

	"codegraph.local/oss/pkg/codegraph/polyroots"
)

func TestExtractPolyglotEntryRootsAllFrameworks(t *testing.T) {
	dir := t.TempDir()

	files := map[string]string{
		"go_handlers.go": `package app
import "net/http"
type PaymentCG struct{}
func (PaymentCG) Setup(s any) error { return nil }
func (PaymentCG) Cleanup(s any) error { return nil }
func (PaymentCG) ConsumeClaim(s any, c any) error { return nil }

func registerAll(mux *http.ServeMux, nc any, ch any, rdb any, coll any, rdr any, grpcSrv any) {
	mux.HandleFunc("/v1/pay", handleHTTPPay)
	nc.QueueSubscribe("telemetry.events", "workers", handleNATS)
	ch.Consume("billing.jobs", "c1", false, false, false, false, nil)
	rdb.XReadGroup(nil, nil)
	coll.Watch(nil, nil)
	rdr.FetchMessage(nil)
	pb.RegisterLedgerServer(grpcSrv, &ledgerImpl{})
}
func handleHTTPPay(w http.ResponseWriter, r *http.Request) {}
func handleNATS(m any) {}
type ledgerImpl struct{}
`,
		"KafkaAndRabbit.java": `package demo;
public class Listeners {
	@KafkaListener(topics = "ledger.tx")
	public void onLedgerTx(String msg) {}

	@RabbitListener(queues = "dlq.retry")
	public void onRetryQueue(String msg) {}

	@ChangeUnit(id = "001-init")
	public void migrateUsers() {}

	@PostMapping("/api/orders")
	public void createOrder() {}
}
`,
		"roles/storage.lua": `local role_name = 'billing_storage'
box.schema.func.create('settle_account', {if_not_exists = true})
redis.register_function('token_bucket_eval', function(keys, args) return 1 end)
local function apply_config(conf, opts)
	return true
end
`,
		"worker.py": `import pymongo
@kafka.consumer("events.v1")
async def handle_py_kafka(msg):
    pass

@celery_app.task
def send_invoice_email(uid):
    pass

@app.get("/healthz")
def healthz_endpoint():
    return {"ok": True}

def poll_stream(r):
    r.xreadgroup("grp", "c1", {"s": ">"})
`,
		"consumer.ts": `import { Kafka } from 'kafkajs';
import amqp from 'amqplib';
import { connect } from 'nats';
import { MongoClient } from 'mongodb';
const run = async (consumer: any, channel: any, nc: any, app: any) => {
  await consumer.run({ eachMessage: onKafkaBatchItem });
  channel.consume('audit.q', onRabbitMsg);
  nc.subscribe('metrics.v1', onNatsMetric);
  app.post('/webhooks', onWebhookPost);
};
export class Migration01 {
  async up(db: any) {}
}
`,
		"schema.sql": `CREATE MATERIALIZED VIEW IF NOT EXISTS mv_hourly_spend TO spend_agg AS SELECT 1;
CREATE FUNCTION normalize_iban(s TEXT) RETURNS TEXT;
`,
		"udf.xml": `<functions><function><name>ch_custom_hash</name></function></functions>`,
	}

	for rel, content := range files {
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// ADV-7: Symlink pointing outside rootDir must be ignored safely.
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "escaped.go")
	if err := os.WriteFile(outsideSecret, []byte(`package esc
type EvilCG struct{}
func (EvilCG) Setup(a any) error { return nil }
func (EvilCG) Cleanup(a any) error { return nil }
func (EvilCG) ConsumeClaim(a any, b any) error { return nil }
`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(outsideSecret, filepath.Join(dir, "symlink_escape.go"))
	_ = os.Symlink(outsideDir, filepath.Join(dir, "symlink_dir_escape"))

	roots, err := polyroots.ExtractPolyglotEntryRoots(dir)
	if err != nil {
		t.Fatalf("ExtractPolyglotEntryRoots failed: %v", err)
	}

	bySym := make(map[string]polyroots.PolyglotEntryRoot, len(roots))
	for _, r := range roots {
		bySym[r.SymbolID] = r
		if r.SymbolID == "EvilCG.ConsumeClaim" {
			t.Fatalf("symlink escape leaked external symbol into roots: %+v", r)
		}
	}

	wantSymbols := []string{
		"PaymentCG.ConsumeClaim",
		"handleHTTPPay",
		"handleNATS",
		"ledgerImpl",
		"registerAll",
		"onLedgerTx",
		"onRetryQueue",
		"migrateUsers",
		"createOrder",
		"billing_storage",
		"settle_account",
		"token_bucket_eval",
		"apply_config",
		"handle_py_kafka",
		"send_invoice_email",
		"healthz_endpoint",
		"xreadgroup_worker",
		"onKafkaBatchItem",
		"onRabbitMsg",
		"onNatsMetric",
		"onWebhookPost",
		"up",
		"mv_hourly_spend",
		"normalize_iban",
		"ch_custom_hash",
	}
	for _, sym := range wantSymbols {
		if _, ok := bySym[sym]; !ok {
			t.Errorf("missing expected polyglot root %q; got %d roots", sym, len(roots))
		}
	}

	// Verify deterministic concurrent execution under -race.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r2, err := polyroots.ExtractPolyglotEntryRoots(dir)
			if err != nil || len(r2) != len(roots) {
				t.Errorf("concurrent ExtractPolyglotEntryRoots mismatch: len=%d want=%d err=%v", len(r2), len(roots), err)
			}
		}()
	}
	wg.Wait()
}

func FuzzExtractPolyglotRootsFromFile(f *testing.F) {
	f.Add("handler.go", []byte("package p\nfunc f() {}\n"))
	f.Add("proc.lua", []byte("box.schema.func.create('x')\n"))
	f.Add("Listener.java", []byte("@KafkaListener(topics=\"t\")\npublic void onMsg(String s) {}\n"))
	f.Add("view.sql", []byte("CREATE MATERIALIZED VIEW mv_x TO dst AS SELECT 1;\n"))
	f.Fuzz(func(t *testing.T, name string, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		_, _ = polyroots.ExtractPolyglotRootsFromFile(name, data)
	})
}
