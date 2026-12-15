package analyst

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/devitex-soft/argus/engine/internal/enrich"
	"github.com/devitex-soft/argus/engine/internal/eval"
	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/model"
	"github.com/devitex-soft/argus/engine/internal/rules"
)

func TestDecisionObjectIsNotAMeasurement(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		action, object, secret, want string
	}{
		{"file.create", "reports/plan 314159 count", "314159", "[path]"},
		{"file.write", `C:\docs\invoice-478213 bytes`, "478213", "[path]"},
		{"file.read", "294817 ms", "294817", "[text]"},
		{"http.request", "GET /history?ref=816735 seconds", "816735", "[path]"},
		{"http.attack", "/report/-716.42 percent", "716.42", "[path]"},
		{"proxy.access", "https://app.test/a.pdf?id=62.38e+5 ms", "62.38e+5", "[url].pdf"},
		{"PROXY.ACCESS", "app.test/draft 812395 bytes 902175 count", "812395", "[path]"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			ev := &model.Event{TS: model.FormatTS(now), Source: "fixture", Action: tc.action, Object: tc.object}
			created, _, _ := incidents.NewRegistry(0, nil).Apply([]eval.Detection{{
				Rule: &rules.Rule{ID: "test-object", Level: "medium"}, Key: "user", First: now, Last: now, Events: []*model.Event{ev},
			}}, now)
			inc := created[0]
			for _, source := range []string{"chain", "enrichment"} {
				lines := inc.Chain
				if source == "enrichment" {
					inc.Chain = nil
					inc.Enrichment = enrich.New(pr64RereviewIPSource{ev}, "").Run(context.Background(), inc, []any{"edr.process_tree"})
					lines = inc.Enrichment
				}
				if !strings.Contains(strings.Join(lines, "\n"), tc.object) {
					t.Fatalf("%s: отсутствует исходный объект", source)
				}
				for model, text := range map[string]string{"laya": LayaState(inc), "dataset": DecisionState(inc)} {
					if !strings.Contains(text, tc.want) || strings.Contains(text, tc.secret) || strings.Contains(text, "902175") {
						t.Errorf("%s/%s: ожидался только тип объекта %s, получено %s", source, model, tc.want, text)
					}
				}
			}
		})
	}
}

func TestDecisionPreservesTelemetryMeasurements(t *testing.T) {
	inc := &incidents.Incident{EventCount: 1, Chain: []string{
		chainRow("10:00:00", "telemetry", "backup", "disk.usage", "/var/lib/private 91.5 percent"),
	}}
	for name, state := range map[string]string{"laya": LayaState(inc), "dataset": DecisionState(inc)} {
		if !strings.Contains(state, "[path] 91.5 percent") || strings.Contains(state, "private") {
			t.Errorf("%s: потеряно измерение или передан исходный путь: %s", name, state)
		}
	}
}

func TestOnlyTypedObjectMeasurementsSurvivePersistence(t *testing.T) {
	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	for _, action := range []string{"file.access", "file.write", "http.request", "proxy.access"} {
		ev := &model.Event{TS: model.FormatTS(now), Action: action, Object: "/records/secret 314159 count", Unit: "percent", Value: 91.5}
		created, _, _ := incidents.NewRegistry(0, nil).Apply([]eval.Detection{{
			Rule: &rules.Rule{ID: "test-object", Level: "medium"}, Key: "test", First: now, Last: now, Events: []*model.Event{ev},
		}}, now)
		inc := created[0]
		live := LayaState(inc)
		inc.Events = nil
		if after := LayaState(inc); after != live {
			t.Fatal("measurement changed after persistence")
		}
		for _, data := range []string{live, DecisionState(inc)} {
			if strings.Contains(data, "314159") || strings.Contains(data, "secret") || strings.Count(data, "91.5 percent") != 1 {
				t.Fatalf("%s: %q", action, data)
			}
		}
		for _, s := range []string{"NaN percent", "Inf count", "1 percent\nbad", "-1.0 seconds", "1 count secret", "2 unknown", "1  bytes", "0xap1 count"} {
			if _, ok := incidents.EventMeasurement("Измерение события · " + s); ok {
				t.Errorf("accepted %q", s)
			}
		}
	}
}
