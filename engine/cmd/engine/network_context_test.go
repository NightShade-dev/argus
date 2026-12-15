package main

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/devitex-soft/argus/engine/internal/analyst"
	"github.com/devitex-soft/argus/engine/internal/dataset"
	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/model"
	"github.com/devitex-soft/argus/engine/internal/respond"
	"github.com/devitex-soft/argus/engine/internal/store"
)

func TestNetworkContextIncidentLifecycle(t *testing.T) {
	for _, spec := range []string{"", "enrich: [cmdb.owner]\n"} {
		t.Run("enrich="+strings.TrimSpace(spec), func(t *testing.T) {
			f := newFakeCH(t)
			rule, _, _ := strings.Cut(respondRule, "respond:")
			e := testEngine(t, f, rulesDirWith(t, map[string]string{"waf.yml": rule + spec}), respond.Config{}, "s", "s")
			ctx := context.Background()
			ev := &model.Event{
				TS: "2026-09-10 10:00:00.000", SourceClass: "waf", Source: "waf.modsecurity",
				Action: "http.attack", Outcome: "allow", Node: "secret-service", SrcIP: "8.8.8.8",
				Attrs: map[string]string{"src_ip_reputation": "listed", "src_as_country": "DE", "src_asn": "4200765432",
					"src_as_org": "secret-organization", "service": "private-service", "email": "alice@example.test"},
			}
			e.cycle(ctx, e.current(), []*model.Event{ev})
			saved := lastIncident(t, f)
			if len(saved.Enrichment) == 0 || !strings.Contains(saved.Enrichment[0], "проверено событий 1 из 1, совпадений 1") {
				t.Fatalf("в первой записи нет сводки: %v", saved.Enrichment)
			}
			if spec != "" && (len(saved.Enrichment) != 2 || !strings.HasPrefix(saved.Enrichment[1], "cmdb:")) {
				t.Fatalf("потеряно обогащение правила: %v", saved.Enrichment)
			}
			if len(e.sched.queue) != 1 {
				t.Fatal("первичный разбор не поставлен в очередь")
			}
			queued := (<-e.sched.queue).inc
			second := *ev
			second.TS, second.Outcome, second.PII = "2026-09-10 10:00:01.000", "deny", 1
			e.cycle(ctx, e.current(), []*model.Event{ev, &second})
			if !slices.Equal(queued.Enrichment, saved.Enrichment) || queued.EventCount != 1 || queued.PII != 0 || len(queued.Events) != 0 {
				t.Fatal("первичный разбор должен получить снимок с обогащением без сырых событий")
			}
			rows := f.rows("incidents")
			if len(rows) != 2 || len(e.sched.queue) != 0 {
				t.Fatalf("ожидалось одно обновление без повторного запуска аналитика: %d записей", len(rows))
			}
			f.mu.Lock()
			f.selects["SELECT * FROM incidents_current WHERE incident_id ="] = rows[1]
			f.mu.Unlock()
			read, err := e.ch.CurrentIncident(ctx, saved.IncidentID)
			if err != nil || read == nil || len(read.Events) != 0 {
				t.Fatalf("чтение инцидента: %v", err)
			}
			if read.Status != saved.Status || read.PII != 1 || len(read.Enrichment) != len(saved.Enrichment) ||
				!slices.Equal(read.Enrichment[1:], saved.Enrichment[1:]) || !strings.Contains(read.Enrichment[0], "WAF пропустил 1, отклонил 1") {
				t.Fatalf("обновление потеряло контекст или изменило статус: %+v", read)
			}
			live := e.reg.OpenByRule(saved.RuleID)
			if live == nil || analyst.DecisionState(live) != analyst.DecisionState(read) {
				t.Fatal("состояние решения изменилось после сериализации")
			}
			record := dataset.Build(store.LabeledIncident{Incident: *read, Label: store.ClosureLabel{Disposition: "benign", LabeledByHuman: true}}, "synthetic")
			if record == nil || !record.PII || strings.Count(record.State, read.Enrichment[0]) != 1 {
				t.Fatalf("сводка не дошла до состояния модели решения: %+v", record)
			}
			for _, secret := range []string{"8.8.8.8", "4200765432", "secret-organization", "private-service", "secret-service", "alice@example.test"} {
				if strings.Contains(record.State, secret) || strings.Contains(read.Enrichment[0], secret) {
					t.Fatalf("раскрыто поле %q", secret)
				}
			}
			// После рестарта в реестре только сохранённые строки. Окно сменилось.
			e.reg = incidents.NewRegistry(1, []incidents.Incident{*read})
			next := *ev
			next.TS, next.Attrs = "2026-09-10 10:00:02.000", nil
			e.cycle(ctx, e.current(), []*model.Event{&next})
			latest := lastIncident(t, f)
			if len(latest.Enrichment) != len(saved.Enrichment) || !strings.Contains(latest.Enrichment[0], "проверено событий 0 из 1, совпадений 0") {
				t.Fatalf("после рестарта осталась устаревшая сводка: %v", latest.Enrichment)
			}
		})
	}
}
