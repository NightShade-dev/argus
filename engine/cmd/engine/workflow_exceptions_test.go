package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devitex-soft/argus/engine/internal/model"
	"github.com/devitex-soft/argus/engine/internal/respond"
	"github.com/devitex-soft/argus/engine/internal/store"
)

const closeWithException = `{"actor":"operator","role":"analyst","kind":"status","status":"false_positive","reason":"Плановая проверка","label":{"ops_cause":"false_positive","ops_act_now":false,"ops_urgency":1},"exceptions":[{"field":"node","value":"nas"}]}`

func TestWorkflowExceptionConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name, payload, failure   string
		code, states, exceptions int
	}{
		{"success", closeWithException, "", 200, 1, 1},
		{"other owner", strings.Replace(closeWithException, "operator", "other", 1), "", 409, 0, 0},
		{"unsupported", strings.Replace(closeWithException, "node", "action", 1), "", 409, 0, 0},
		{"duplicate", strings.Replace(closeWithException, `}]}`, `},{"field":"node","value":"other"}]}`, 1), "", 409, 0, 0},
		{"wrong transition", strings.ReplaceAll(closeWithException, "false_positive", "closed"), "", 409, 0, 0},
		{"unconfirmed state", closeWithException, "incident_state_events", 502, 0, 0},
		{"unconfirmed exception", closeWithException, "rule_exceptions", 200, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeCH(t)
			e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}), respond.Config{}, "s", "s")
			f.selects["FROM incidents_current WHERE incident_id ="] = `{"incident_id":"INC-1","rule_id":"test-disk","status":"in_progress","owner":"operator","tags":["ops.storage"]}`
			f.selects["max(revision)"] = `{"revision":"1"}`
			f.fail[tc.failure] = true
			code, resp := do(t, e.handler(), http.MethodPost, "/incidents/INC-1/workflow", e.token, tc.payload)
			rows := f.rows("rule_exceptions")
			if code != tc.code || len(f.rows("incident_state_events")) != tc.states || len(rows) != tc.exceptions {
				t.Fatalf("HTTP %d: %s, exceptions %v", code, resp, rows)
			}
			if code != 200 {
				return
			}
			var result struct {
				Confirmed []string `json:"confirmed_exceptions"`
			}
			if json.Unmarshal([]byte(resp), &result) != nil || result.Confirmed == nil || len(result.Confirmed) != tc.exceptions {
				t.Fatal(resp)
			}
			if len(rows) > 0 {
				var row map[string]any
				if json.Unmarshal([]byte(rows[0]), &row) != nil || result.Confirmed[0] != "node" || row["field"] != "node" || row["value"] != "nas" || row["created_by"] != "operator" || row["incident_id"] != "INC-1" || row["rule_id"] != "test-disk" || row["active"] != float64(1) {
					t.Fatalf("response %s, row %v", resp, row)
				}
			}
		})
	}
}

// Снимок исключений уже снят, но ещё не вернулся в cycle. За это время
// оператор завершил INC-1 с исключением. Старый снимок не должен открыть INC-2.
func TestWorkflowCloseDuringExceptionRead(t *testing.T) {
	f := newFakeCH(t)
	e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}), respond.Config{}, "s", "s")
	ctx := context.Background()
	buf := retryEvents()
	e.cycle(ctx, e.current(), buf)
	read, resume := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		f.srv.Config.Handler.ServeHTTP(w, r)
		if bytes.Contains(body, []byte("FROM rule_exceptions")) {
			once.Do(func() { close(read); <-resume })
		}
	}))
	defer srv.Close()
	defer unblock()
	e.ch = store.New(srv.URL, "argus", "default", "")
	next := *buf[0]
	next.TS = "2026-09-10 10:01:00.000"
	done := make(chan struct{})
	go func() { defer close(done); e.cycle(ctx, e.current(), []*model.Event{&next}) }()
	select {
	case <-read:
	case <-done:
		t.Fatal("cycle skipped exception lookup")
	}
	f.mu.Lock()
	f.selects["FROM incidents_current WHERE incident_id ="] = `{"incident_id":"INC-1","rule_id":"test-disk","status":"in_progress","owner":"operator","tags":["ops.storage"],"last_ts":"2026-09-10 10:00:00.000"}`
	f.selects["max(revision)"] = `{"revision":"1"}`
	f.mu.Unlock()
	code, resp := do(t, e.handler(), http.MethodPost, "/incidents/INC-1/workflow", e.token, closeWithException)
	if code != http.StatusOK || len(f.rows("rule_exceptions")) != 1 {
		t.Fatalf("HTTP %d: %s", code, resp)
	}
	f.mu.Lock()
	f.selects["FROM incidents_current WHERE incident_id IN"] = `{"incident_id":"INC-1","status":"false_positive","owner":"operator","last_ts":"2026-09-10 10:00:00.000","event_count":1}`
	f.selects["FROM rule_exceptions"] = `{"rule_id":"test-disk","field":"node","value":"nas"}`
	f.mu.Unlock()
	unblock()
	<-done
	// Завершившийся поздно пустой SELECT не должен стереть подтверждение
	// исключения, даже если следующий SELECT завершится ошибкой.
	f.mu.Lock()
	f.selects["FROM rule_exceptions"] = "Code: 159. DB::Exception: timeout"
	f.mu.Unlock()
	e.cycle(ctx, e.current(), []*model.Event{&next})
	f.mu.Lock()
	f.selects["FROM rule_exceptions"] = `{"rule_id":"test-disk","field":"node","value":"nas"}`
	f.mu.Unlock()
	e.cycle(ctx, e.current(), nil)
	if rows := f.rows("incidents"); len(rows) != 1 {
		t.Fatalf("stale snapshot reopened excluded incident: %v", rows)
	}
}

// Закрытие подтверждено до начала цикла. Ошибка чтения исключений не должна
// ни открыть инцидент повторно, ни скрыть событие другого узла.
func TestWorkflowExceptionReadFailure(t *testing.T) {
	for _, tc := range []struct {
		name, failure string
		unconfirmed   bool
	}{
		{"confirmed", "Code: 159. DB::Exception: timeout", false},
		{"unconfirmed", "Code: 159. DB::Exception: timeout", true},
		{"incomplete", `{"rule_id":"test-disk","field":"node","value":"other"}` + "\n" + `{"rule_id":`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeCH(t)
			e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}), respond.Config{}, "s", "s")
			ctx := context.Background()
			buf := retryEvents()
			e.cycle(ctx, e.current(), buf)
			f.mu.Lock()
			f.selects["FROM incidents_current WHERE incident_id ="] = `{"incident_id":"INC-1","rule_id":"test-disk","status":"in_progress","owner":"operator","tags":["ops.storage"],"last_ts":"2026-09-10 10:00:00.000"}`
			f.selects["max(revision)"] = `{"revision":"1"}`
			f.fail["rule_exceptions"] = tc.unconfirmed
			f.mu.Unlock()
			code, resp := do(t, e.handler(), http.MethodPost, "/incidents/INC-1/workflow", e.token, closeWithException)
			if code != http.StatusOK || (len(f.rows("rule_exceptions")) == 0) != tc.unconfirmed {
				t.Fatalf("HTTP %d: %s", code, resp)
			}
			f.mu.Lock()
			f.selects["FROM incidents_current WHERE incident_id IN"] = `{"incident_id":"INC-1","status":"false_positive","owner":"operator","last_ts":"2026-09-10 10:00:00.000","event_count":1}`
			f.selects["FROM rule_exceptions"] = tc.failure
			f.mu.Unlock()
			next := *buf[0]
			next.TS = "2026-09-10 10:01:00.000"
			other := next
			other.Node = "other"
			e.cycle(ctx, e.current(), []*model.Event{&next, &other})
			want := 2
			if tc.unconfirmed {
				want++
			}
			rows := f.rows("incidents")
			if len(rows) != want || e.m.incidentsCreated.Load() != int64(want) || len(e.sched.queue) != want || !strings.Contains(strings.Join(rows, "\n"), `"node":"other"`) {
				t.Fatalf("expected %d incidents including other node, got %v", want, rows)
			}
			if tc.unconfirmed {
				return
			}
			e.cycle(ctx, e.current(), []*model.Event{&next})
			if len(f.rows("incidents")) != want {
				t.Fatal("second failed read dropped the exception")
			}
			// После восстановления полная пустая выборка отзывает исключение.
			f.mu.Lock()
			delete(f.selects, "FROM rule_exceptions")
			f.mu.Unlock()
			e.cycle(ctx, e.current(), []*model.Event{&next})
			if len(f.rows("incidents")) != want+1 {
				t.Fatal("revoked exception still suppressed detections")
			}
		})
	}
}

func TestWorkflowExceptionFallbackExpires(t *testing.T) {
	f := newFakeCH(t)
	e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}), respond.Config{}, "s", "s")
	ctx := context.Background()
	f.selects["FROM rule_exceptions"] = `{"rule_id":"test-disk","field":"node","value":"nas"}`
	e.cycle(ctx, e.current(), retryEvents())
	f.mu.Lock()
	f.selects["FROM rule_exceptions"] = "Code: 159. DB::Exception: timeout"
	f.mu.Unlock()
	e.cycle(ctx, e.current(), retryEvents())
	if len(f.rows("incidents")) != 0 {
		t.Fatal("lost the most recent complete snapshot")
	}
	e.workflowMu.Lock()
	for k := range e.confirmedExceptions {
		e.confirmedExceptions[k] = time.Now().Add(-exceptionFallbackTTL)
	}
	e.workflowMu.Unlock()
	e.cycle(ctx, e.current(), retryEvents())
	if len(f.rows("incidents")) != 1 || len(e.confirmedExceptions) != 0 {
		t.Fatal("expired exception survived a prolonged outage")
	}
}
