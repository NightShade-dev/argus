package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/devitex-soft/argus/collector/internal/model"
	"github.com/devitex-soft/argus/collector/internal/sink"
)

// Настоящий приём UDP до первого flush. По строкам места достаточно,
// по байтам влезает лишь одна запись вместе с ещё не сброшенным батчем.
func TestCollectorPendingBytes(t *testing.T) {
	if os.Getenv("ARGUS_PENDING_CHILD") == "1" {
		os.Args = []string{"collector"}
		main()
		return
	}
	dir := t.TempDir()
	port := freePort(t)
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := udp.LocalAddr()
	udp.Close()
	cfg := filepath.Join(dir, "collector.yml")
	data := fmt.Sprintf(`listeners:
  syslog:
    udp: %q
    tcp: ''
  netflow:
    udp: ''
  http:
    addr: '127.0.0.1:%d'
    token: 'fixture'
batch:
  size: 64
  flush_ms: 60000
`, addr.String(), port)
	if err := os.WriteFile(cfg, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCollectorPendingBytes$")
	cmd.Env = []string{
		"ARGUS_PENDING_CHILD=1",
		"COLLECTOR_CONFIG=" + cfg,
		"SINK_PENDING_ROWS=64",
		"SINK_PENDING_BYTES=12288",
		"CLICKHOUSE_URL=http://127.0.0.1:0",
		"SINK_SPOOL_DIR=" + filepath.Join(dir, "spool"),
		"HOME=" + dir, "TMPDIR=" + dir,
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	defer func() { cancel(); <-done }()
	url := fmt.Sprintf("http://127.0.0.1:%d/healthz", port)
	waitHealthy(t, url, done, 10*time.Second)
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	packet := []byte("<30>Jan  1 00:00:02 host app: " + strings.Repeat("x", 4096) + "\n")
	client := &http.Client{Timeout: time.Second}
	for deadline := time.Now().Add(2 * time.Second); ; {
		if _, err := conn.WriteTo(packet, addr); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
		resp, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		var body struct {
			Total int `json:"events_total"`
			Bytes int `json:"queue_bytes"`
		}
		err = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if body.Total > 1 {
			t.Fatalf("до flush принято %d событий по 8192+ байт (Raw и Object) при лимите 12288", body.Total)
		}
		if time.Now().After(deadline) {
			if body.Total != 1 || body.Bytes < 8192 || body.Bytes > 12288 {
				t.Fatalf("до flush принято %d событий, в памяти %d байт", body.Total, body.Bytes)
			}
			break
		}
	}
}

// Отмена должна освобождать и вход в очередь, и уже зарезервированные
// байты, если отправитель ждал места в канале.
func TestPendingCancelAndReuse(t *testing.T) {
	for _, tc := range []struct {
		name        string
		rows, limit int
	}{
		{"bytes", 8, 6000},
		{"rows", 1, 12000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				q := newPendingQueue(tc.rows, tc.limit)
				item := queuedEvent{event: model.Event{Raw: strings.Repeat("x", 4096)}}
				size := int64(item.event.ApproxSize())
				if err := q.enqueue(t.Context(), item); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- q.enqueue(ctx, item) }()
				synctest.Wait()
				if len(done) != 0 {
					t.Fatal("второе событие не ждёт места")
				}
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatalf("отмена: %v", err)
				}
				if got := q.used.Load(); got != size {
					t.Fatalf("занято %d байт, ожидалось %d", got, size)
				}
				go func() { done <- q.enqueue(t.Context(), item) }()
				synctest.Wait()
				if len(done) != 0 {
					t.Fatal("после отмены снят лимит")
				}
				q.release((<-q.events).bytes)
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				q.release((<-q.events).bytes)
				if q.used.Load() != 0 || len(q.events) != 0 {
					t.Fatal("очередь не освободилась")
				}
			})
		})
	}
}

// Запись крупнее лимита должна дождаться одиночного прохода и сразу
// попасть на диск, даже если обычные условия flush ещё не выполнены.
func TestPendingOversizeAckAndDrain(t *testing.T) {
	dir := t.TempDir()
	pq, err := sink.NewDurableQueue(dir, 1<<20, &sink.Stats{})
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		q := newPendingQueue(8, 1024)
		small := queuedEvent{event: model.Event{Source: "udp"}}
		big := queuedEvent{event: model.Event{Source: "tcp", Raw: strings.Repeat("x", 4096)}, ack: make(chan error, 1)}
		if err := q.enqueue(t.Context(), small); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go durableBatcher(ctx, q, pq, 50, time.Minute, time.Second)
		result := make(chan error, 1)
		go func() { result <- q.enqueue(ctx, big) }()
		synctest.Wait()
		if len(result) > 0 || pq.SpoolBytes() != 0 || q.used.Load() != int64(small.event.ApproxSize()) {
			t.Fatal("крупное событие не дождалось сброса батча")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(result) != 1 || <-result != nil || len(big.ack) != 1 || <-big.ack != nil || pq.Rows() != 2 || q.used.Load() != 0 {
			t.Fatalf("нет подтверждения: на диске %d строк, занято %d байт", pq.Rows(), q.used.Load())
		}
		if err := q.enqueue(ctx, small); err != nil {
			t.Fatal(err)
		}
		cancel()
		time.Sleep(time.Second)
		synctest.Wait()
		if pq.Rows() != 3 || q.used.Load() != 0 {
			t.Fatal("дренаж не освободил резерв")
		}
	})
	recovered, err := sink.NewDurableQueue(dir, 1<<20, &sink.Stats{})
	if err != nil || recovered.Rows() != 3 {
		t.Fatalf("восстановление очереди: %v", err)
	}
}
