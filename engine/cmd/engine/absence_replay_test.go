package main

import (
	"context"
	"testing"
	"time"

	"github.com/devitex-soft/argus/engine/internal/model"
	"github.com/devitex-soft/argus/engine/internal/respond"
)

func TestLateCloseReplayUsesCurrentAbsenceState(t *testing.T) {
	for _, tc := range []struct {
		name      string
		recovered bool
	}{
		{"recovered", true},
		{"still silent", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeCH(t)
			e := testEngine(t, f, rulesDirWith(t, map[string]string{"backup.yml": absenceRule}), respond.Config{}, "s", "s")
			ctx, rs, now := context.Background(), e.current(), time.Now()
			heartbeat := func(age time.Duration) string {
				ev := &model.Event{TS: model.FormatTS(now.Add(-age)), SourceClass: "backup", Node: "nas", ReceivedAt: now}
				if buf, _ := e.ingest(ctx, rs, []*model.Event{ev}, nil); len(buf) != 0 {
					t.Fatal("правило молчания должно учитывать событие вне буфера")
				}
				return ev.TS
			}

			first := heartbeat(90 * time.Minute)
			e.cycle(ctx, rs, nil)
			// При записи более свежей сработки выясняется, что оператор уже
			// закрыл исходный инцидент. Обновление отложено до следующего цикла.
			f.mu.Lock()
			f.selects["FROM incidents_current WHERE incident_id IN"] = `{"incident_id":"INC-1","status":"closed","last_ts":"` + first + `","event_count":1}`
			f.mu.Unlock()
			late := heartbeat(75 * time.Minute)
			e.cycle(ctx, rs, nil)
			if len(f.rows("incidents")) != 1 || e.reg.OpenByRule("t-absence") != nil {
				t.Fatal("закрытие оператором не отменило обновление")
			}
			if tc.recovered {
				heartbeat(time.Minute)
			}
			e.cycle(ctx, rs, nil)
			e.cycle(ctx, rs, nil)
			saved := lastIncident(t, f)
			if tc.recovered {
				if len(f.rows("incidents")) != 1 || e.reg.OpenByRule("t-absence") != nil || e.m.incidentsCreated.Load() != 1 {
					t.Fatalf("после восстановления создан ложный инцидент %s по событию %s", saved.IncidentID, saved.LastTS)
				}
			} else if len(f.rows("incidents")) != 2 || saved.IncidentID != "INC-2" || saved.LastTS != late {
				t.Fatalf("продолжающееся молчание должно дать один новый инцидент: %s %s", saved.IncidentID, saved.LastTS)
			}
		})
	}
}
