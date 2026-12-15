package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/model"
	"github.com/devitex-soft/argus/engine/internal/respond"
	"github.com/devitex-soft/argus/engine/internal/store"
)

const retryRule = `
title: Disk failure
id: test-disk
level: high
tags: [ops.storage]
detection:
  selection: {source.class: storage, action: disk.failure}
  condition: selection
dedupe: 30m
`

func retryEvents() []*model.Event {
	return []*model.Event{{TS: "2026-09-10 10:00:00.000", SourceClass: "storage", Action: "disk.failure", Node: "nas"}}
}

// SELECT остаётся доступен, а INSERT инцидентов не проходит. Новые порции
// не должны бесконечно накапливаться за пределами буфера кандидатов.
func TestPendingWritesPausePollAndResumeAtSameCursor(t *testing.T) {
	f := newFakeCH(t)
	e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}), respond.Config{}, "s", "s")
	e.bufferMax = 1
	f.fail["incidents"] = true
	e.cycle(t.Context(), e.current(), retryEvents())
	cursor := store.StartCursor(time.Now().Add(-time.Minute))
	cursor.Seen[7] = struct{}{}
	var pages int
	count := func([]*model.Event) { pages++ }
	for range 3 {
		got, err := e.pollEvents(t.Context(), cursor, count)
		if err == nil || !reflect.DeepEqual(got, cursor) || pages != 0 || len(e.pendingWrites) != 1 || len(e.sched.queue) != 0 {
			t.Fatalf("poll advanced during write outage: %v, %v, pages %d, pending %d", got, err, pages, len(e.pendingWrites))
		}
	}
	_, metrics := do(t, e.handler(), http.MethodGet, "/metrics", e.mtoken, "")
	if !strings.Contains(metrics, "argus_engine_pending_incident_writes 1\n") {
		t.Fatal("pending incident missing from metrics")
	}
	f.mu.Lock()
	f.fail["incidents"] = false
	f.mu.Unlock()
	if _, err := e.pollEvents(t.Context(), cursor, count); err != nil || pages == 0 {
		t.Fatalf("poll did not resume: %v, pages %d", err, pages)
	}
	if len(f.rows("incidents")) != 1 || len(e.pendingWrites) != 0 || len(e.sched.queue) != 1 {
		t.Fatal("expected one confirmed incident and one analysis after recovery")
	}
	_, metrics = do(t, e.handler(), http.MethodGet, "/metrics", e.mtoken, "")
	if !strings.Contains(metrics, "argus_engine_pending_incident_writes 0\n") {
		t.Fatal("pending incident metric did not recover")
	}
}

func TestPendingSnapshotsBoundedEvenWhenBufferUnlimited(t *testing.T) {
	e := &engine{pendingWrites: make(map[string]incidentWrite)}
	for id := range pendingIncidentHighWater {
		e.pendingWrites[fmt.Sprint(id)] = incidentWrite{inc: &incidents.Incident{}}
	}
	if !e.incidentBacklogFull() {
		t.Fatal("queue of distinct incidents can grow without limit")
	}
	delete(e.pendingWrites, "0")
	if e.incidentBacklogFull() {
		t.Fatal("poll still paused below the high-water mark")
	}
}

func TestIncidentRetryAfterWriteFailure(t *testing.T) {
	for _, mode := range []string{"unchanged", "expired", "new evidence"} {
		t.Run(mode, func(t *testing.T) {
			f := newFakeCH(t)
			e, sink := hookEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}))
			ctx := context.Background()
			buf := retryEvents()
			f.fail["incidents"] = true
			e.cycle(ctx, e.current(), buf)
			if n := e.m.incidentsCreated.Load(); n != 0 || len(e.sched.queue) != 0 || len(f.rows("incidents")) != 0 {
				t.Errorf("до подтверждения INSERT создано %d, в очереди %d", n, len(e.sched.queue))
			}
			f.mu.Lock()
			f.fail["incidents"] = false
			wantCount := uint32(1)
			switch mode {
			case "expired":
				buf = nil
			case "new evidence":
				next := *buf[0]
				next.TS = "2026-09-10 10:00:30.000"
				buf = append(buf, &next)
				wantCount = 2
			}
			f.mu.Unlock()
			e.cycle(ctx, e.current(), buf)
			e.cycle(ctx, e.current(), buf)
			rows := f.rows("incidents")
			if len(rows) != 1 {
				t.Fatalf("строк после восстановления %d, нужна одна", len(rows))
			}
			var saved incidents.Incident
			if err := json.Unmarshal([]byte(rows[0]), &saved); err != nil || saved.IncidentID != "INC-1" || saved.EventCount != wantCount {
				t.Fatalf("записана другая версия: %s (%v)", rows[0], err)
			}
			if e.m.incidentsCreated.Load() != 1 || len(e.sched.queue) != 1 || (<-e.sched.queue).inc.EventCount != wantCount || e.m.analystRejected.Load() != 0 {
				t.Fatal("разбор нужен ровно один раз для подтверждённой версии")
			}
			if got := sink.wait(t, 1); len(got) != 1 || got[0].Incident.ID != "INC-1" {
				t.Fatalf("уведомления: %+v", got)
			}
		})
	}
}

func TestNextDetectionAfterWorkflowClose(t *testing.T) {
	f := newFakeCH(t)
	e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}), respond.Config{}, "s", "s")
	ctx := context.Background()
	buf := retryEvents()
	e.cycle(ctx, e.current(), buf)
	f.mu.Lock()
	f.selects["FROM incidents_current WHERE incident_id ="] = `{"incident_id":"INC-1","status":"in_progress","owner":"operator","tags":["ops.storage"],"last_ts":"2026-09-10 10:00:00.000"}`
	f.selects["max(revision)"] = `{"revision":"1"}`
	f.mu.Unlock()
	act, urgency := true, 2
	_, err := e.transitionIncident(ctx, "INC-1", workflowRequest{Actor: "operator", Role: "analyst", Kind: "status", Status: incidents.StatusClosed, Reason: "Проверили диск", Label: &closureLabel{OpsCause: "disk", OpsActNow: &act, OpsUrgency: &urgency}})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.selects["FROM incidents_current WHERE incident_id IN"] = `{"incident_id":"INC-1","status":"closed","owner":"operator","last_ts":"2026-09-10 10:00:00.000"}`
	f.mu.Unlock()
	next := *buf[0]
	next.TS = "2026-09-10 10:02:00.000"
	buf = append(buf, &next)
	e.cycle(ctx, e.current(), buf)
	if rows := f.rows("incidents"); len(rows) != 2 {
		t.Fatalf("в первый же цикл ожидается новая запись, получено %d строк", len(rows))
	}
	e.cycle(ctx, e.current(), buf)
	rows := f.rows("incidents")
	var saved incidents.Incident
	if len(rows) != 2 || json.Unmarshal([]byte(rows[1]), &saved) != nil || saved.IncidentID != "INC-2" || saved.LastTS != next.TS || saved.Status != incidents.StatusNew {
		t.Fatalf("после повтора: %v", rows)
	}
}

func TestWorkflowTakeBeforeSweep(t *testing.T) {
	f := newFakeCH(t)
	e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule + "\nauto_close: 1h\n"}), respond.Config{}, "s", "s")
	ctx := context.Background()
	inc := incidents.Incident{IncidentID: "INC-1", RuleID: "test-disk", ActorName: "nas", Node: "nas", Status: incidents.StatusNew, LastTS: "2000-09-10 10:00:00.000"}
	e.reg = incidents.NewRegistry(1, []incidents.Incident{inc})
	f.selects["FROM incidents_current WHERE incident_id ="] = `{"incident_id":"INC-1","status":"new","last_ts":"2000-09-10 10:00:00.000"}`
	f.selects["max(revision)"] = `{"revision":"0"}`
	if _, err := e.transitionIncident(ctx, "INC-1", workflowRequest{Actor: "operator", Role: "analyst", Kind: "take"}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.selects["FROM incidents_current WHERE incident_id IN"] = `{"incident_id":"INC-1","status":"in_progress","owner":"operator"}`
	f.mu.Unlock()
	e.cycle(ctx, e.current(), nil)
	got := e.reg.OpenByRule(inc.RuleID)
	if got == nil || got.Status != incidents.StatusInProgress || got.Owner != "operator" || len(f.rows("incidents")) != 0 || len(f.rows("incident_state_events")) != 1 || e.m.incidentsClosed.Load() != 0 {
		t.Fatalf("таймер закрыл взятый в работу инцидент: %+v", got)
	}
}

func TestIncidentRetriesKeepOnlyLatestVersion(t *testing.T) {
	f := newFakeCH(t)
	e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}), respond.Config{}, "s", "s")
	ctx := context.Background()
	f.fail["incidents"] = true
	buf := retryEvents()
	for i := 0; i < 20; i++ {
		buf = append(buf, buf[0])
		e.cycle(ctx, e.current(), buf)
		if len(e.pendingWrites) != 1 || len(e.sched.queue) != 0 {
			t.Fatalf("цикл %d: отложено %d, в анализе %d", i, len(e.pendingWrites), len(e.sched.queue))
		}
	}
	f.mu.Lock()
	f.fail["incidents"] = false
	f.mu.Unlock()
	e.cycle(ctx, e.current(), nil)
	if saved := lastIncident(t, f); len(f.rows("incidents")) != 1 || saved.EventCount != uint32(len(buf)) || len(e.pendingWrites) != 0 || len(e.sched.queue) != 1 {
		t.Fatalf("после восстановления: %+v", saved)
	}
}

// Первая запись прошла в ClickHouse, но ответ оборвался. Вторая
// сработка приходит на другом узле, пока проверяем первую по ID.
func TestIncidentLostReplyAndIndependentNewBatch(t *testing.T) {
	for _, lost := range []bool{false, true} {
		name := "permanent error"
		if lost {
			name = "lost response"
		}
		t.Run(name, func(t *testing.T) {
			f := newFakeCH(t)
			e, sink := hookEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}))
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				f.mu.Lock()
				defer f.mu.Unlock()
				if strings.HasPrefix(r.URL.Query().Get("query"), "INSERT INTO incidents FORMAT") {
					row := strings.TrimSpace(string(body))
					if strings.Contains(row, "INC-1") {
						if !lost {
							http.Error(w, "write failed", 500)
							return
						}
						f.inserts["incidents"] = append(f.inserts["incidents"], row)
						f.selects["INC-1"] = row
						panic(http.ErrAbortHandler)
					}
					f.inserts["incidents"] = append(f.inserts["incidents"], row)
				} else if strings.Contains(string(body), "FROM incidents_current WHERE incident_id IN") && strings.Contains(r.URL.Query().Get("param_ids"), "INC-1") {
					_, _ = io.WriteString(w, f.selects["INC-1"])
				}
			}))
			defer srv.Close()
			e.ch = store.New(srv.URL, "argus", "default", "")
			ctx := context.Background()
			buf := retryEvents()
			e.cycle(ctx, e.current(), buf)
			if e.m.incidentsCreated.Load() != 0 || len(e.sched.queue) != 0 {
				t.Fatal("ошибка INSERT подтверждена преждевременно")
			}
			buf = retryEvents()
			buf[0].Node = "other"
			e.cycle(ctx, e.current(), buf)
			e.cycle(ctx, e.current(), nil)
			want := 1
			if lost {
				want = 2
			}
			if rows := f.rows("incidents"); len(rows) != want || !strings.Contains(rows[want-1], "INC-2") || int(e.m.incidentsCreated.Load()) != want || len(e.sched.queue) != want {
				t.Fatalf("ожидается %d сохранённых и запланированных, имеем %d строк и %d заданий", want, len(rows), len(e.sched.queue))
			}
			if got := sink.wait(t, want); len(got) != want {
				t.Fatalf("уведомлений %d, нужно %d", len(got), want)
			}
		})
	}
}

func TestLostReplyOwnAutomaticTransition(t *testing.T) {
	for _, kind := range []string{"auto_close", "auto_escalate"} {
		t.Run(kind, func(t *testing.T) {
			f := newFakeCH(t)
			e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule + "\nclose_on: {action: disk.recovered}\n"}), respond.Config{}, "s", "s")
			ctx := context.Background()
			f.fail["incidents"] = true
			buf := retryEvents()
			if kind == "auto_close" {
				next := *buf[0]
				next.Action = "disk.recovered"
				next.TS = "2026-09-10 10:01:00.000"
				buf = append(buf, &next)
			} else {
				e.current()[0].AutoClose = "1h"
				e.current()[0].AutoCloseAction = "escalate"
				e.reg = incidents.NewRegistry(1, []incidents.Incident{{IncidentID: "INC-1", RuleID: "test-disk", Status: incidents.StatusNew, ActorName: "nas", Node: "nas", FirstTS: "2000-09-10 10:00:00.000", LastTS: "2000-09-10 10:00:00.000", EventCount: 1}})
				buf = nil
			}
			e.cycle(ctx, e.current(), buf)
			p := e.pendingWrites["INC-1"]
			if !p.automatic || p.inc == nil {
				t.Fatal("не подготовлен переход")
			}
			// Сервер успел применить INSERT. Состояние из SELECT точно
			// соответствует посланной версии, включая заметку и время.
			raw, err := json.Marshal(p.inc)
			if err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			f.fail["incidents"] = false
			f.inserts["incidents"] = []string{string(raw)}
			f.selects["FROM incidents_current WHERE incident_id IN"] = strings.Replace(string(raw), `"updated_at"`, `"updated_max"`, 1)
			f.selects["max(revision)"] = `{"revision":"0"}`
			f.mu.Unlock()
			e.cycle(ctx, e.current(), nil)
			e.cycle(ctx, e.current(), nil)
			rows := f.rows("incident_state_events")
			if len(f.rows("incidents")) != 1 || len(rows) != 1 || !strings.Contains(rows[0], kind) || len(e.pendingWrites) != 0 {
				t.Fatalf("ожидается подтверждение одной версии и один переход: %v", rows)
			}
			if kind == "auto_close" && (len(e.sched.queue) != 1 || e.m.incidentsCreated.Load() != 1 || e.m.incidentsClosed.Load() != 1) {
				t.Fatal("не подтверждено создание вместе с закрытием")
			}
		})
	}
}

func TestOperatorFinalStateWinsLostReply(t *testing.T) {
	f := newFakeCH(t)
	e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}), respond.Config{}, "s", "s")
	f.fail["incidents"] = true
	ctx := context.Background()
	e.cycle(ctx, e.current(), retryEvents())
	if len(e.pendingWrites) != 1 {
		t.Fatal("первичная запись не отложена")
	}
	f.mu.Lock()
	f.fail["incidents"] = false
	f.selects["FROM incidents_current WHERE incident_id IN"] = `{"incident_id":"INC-1","status":"false_positive","owner":"operator","last_ts":"2026-09-10 10:00:00.000","event_count":1}`
	f.mu.Unlock()
	e.operatorChanges = map[string]incidents.Operator{"INC-1": {Status: incidents.StatusFalsePositive, Owner: "operator", LastTS: "2026-09-10 10:00:00.000"}}
	e.cycle(ctx, e.current(), nil)
	if len(e.sched.queue) != 0 || e.m.incidentsCreated.Load() != 0 || len(e.pendingWrites) != 0 || len(f.rows("incidents")) != 0 {
		t.Fatal("закрытый оператором инцидент не должен попасть в повторную запись, анализ и уведомления")
	}
}

func TestLateCloseReplayRespectsNewExclusion(t *testing.T) {
	for _, excluded := range []bool{false, true} {
		f := newFakeCH(t)
		e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}), respond.Config{}, "s", "s")
		ctx := context.Background()
		buf := retryEvents()
		e.cycle(ctx, e.current(), buf)
		f.mu.Lock()
		f.selects["FROM incidents_current WHERE incident_id IN"] = `{"incident_id":"INC-1","status":"false_positive","owner":"operator","last_ts":"2026-09-10 10:00:00.000","event_count":1}`
		f.mu.Unlock()
		next := *buf[0]
		next.TS = "2026-09-10 10:01:00.000"
		e.cycle(ctx, e.current(), []*model.Event{&next})
		want := 2
		if excluded {
			want = 1
			f.mu.Lock()
			f.selects["FROM rule_exceptions"] = `{"rule_id":"test-disk","field":"node","value":"nas"}`
			f.mu.Unlock()
		}
		e.cycle(ctx, e.current(), nil)
		e.cycle(ctx, e.current(), nil)
		if got := len(f.rows("incidents")); got != want {
			t.Fatalf("исключение %v: записано %d, нужно %d", excluded, got, want)
		}
	}
}

func TestLateCloseReplayPreservesNewestEvent(t *testing.T) {
	f := newFakeCH(t)
	e := testEngine(t, f, rulesDirWith(t, map[string]string{"disk.yml": retryRule}), respond.Config{}, "s", "s")
	ctx := context.Background()
	buf := retryEvents()
	e.cycle(ctx, e.current(), buf)
	f.mu.Lock()
	f.selects["FROM incidents_current WHERE incident_id IN"] = `{"incident_id":"INC-1","status":"closed","owner":"operator","last_ts":"2026-09-10 10:00:00.000","event_count":1}`
	f.mu.Unlock()
	next := *buf[0]
	next.TS = "2026-09-10 10:01:00.000"
	e.cycle(ctx, e.current(), append(buf, &next))
	// В буфере осталось только самое свежее событие. В отложенной
	// сработке больше событий, но они старее.
	latest := next
	latest.TS = "2026-09-10 10:02:00.000"
	e.cycle(ctx, e.current(), []*model.Event{&latest})
	if saved := lastIncident(t, f); saved.IncidentID != "INC-2" || saved.LastTS != latest.TS || len(f.rows("incidents")) != 2 {
		t.Fatalf("повтор сдвинул время последней сработки назад: %s %s", saved.IncidentID, saved.LastTS)
	}
}
