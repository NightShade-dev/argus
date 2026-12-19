package incidents

import (
	"testing"
	"time"
)

// Снятый ответственный: инцидент 3 часа «в работе» без событий, автозакрытие
// через час. После снятия он ждёт в очереди полный интервал от момента снятия.
func TestSweepWaitsFullIntervalAfterUnassign(t *testing.T) {
	now := time.Date(2026, 8, 14, 9, 0, 0, 0, time.UTC)
	hour := func(string) AutoClose { return AutoClose{After: time.Hour} }
	for _, escalate := range []bool{false, true} {
		reg := NewRegistry(1, []Incident{{IncidentID: "INC-1", RuleID: "r", Status: StatusInProgress, Owner: "anna", ActorName: "a",
			LastTS: "2026-08-14 06:00:00.000", CreatedAt: "2026-08-14 06:00:00", UpdatedAt: "2026-08-14 06:10:00"}})
		policy := func(id string) AutoClose { p := hour(id); p.Escalate = escalate; return p }
		if closed, esc := reg.Sweep(policy, now); len(closed)+len(esc) != 0 {
			t.Fatal("в работе автоматика не трогает")
		}
		reg.SyncOperators(map[string]Operator{"INC-1": {Status: StatusNew, Owner: "", UpdatedAt: "2026-08-14 09:00:00.000"}})
		if closed, esc := reg.Sweep(policy, now.Add(time.Minute)); len(closed)+len(esc) != 0 {
			t.Fatalf("escalate=%v: снятый закрыт/эскалирован на следующем цикле: %+v %+v", escalate, closed, esc)
		}
		closed, esc := reg.Sweep(policy, now.Add(61*time.Minute))
		if escalate && len(esc) != 1 || !escalate && len(closed) != 1 {
			t.Fatalf("escalate=%v: через полный интервал от снятия — по правилу: %+v %+v", escalate, closed, esc)
		}
	}
}

// После рестарта момент снятия берётся из updated_at инцидента без ответственного.
func TestSweepRestoredUnownedCountsFromUpdatedAt(t *testing.T) {
	now := time.Date(2026, 8, 14, 9, 30, 0, 0, time.UTC)
	reg := NewRegistry(1, []Incident{
		{IncidentID: "INC-1", RuleID: "r", Status: StatusNew, ActorName: "a", LastTS: "2026-08-14 06:00:00.000", UpdatedAt: "2026-08-14 09:00:00.000"},
		{IncidentID: "INC-2", RuleID: "r", Status: StatusObserving, Owner: "anna", ActorName: "b", LastTS: "2026-08-14 06:00:00.000", UpdatedAt: "2026-08-14 09:00:00.000"},
	})
	closed, _ := reg.Sweep(func(string) AutoClose { return AutoClose{After: time.Hour} }, now)
	if len(closed) != 1 || closed[0].IncidentID != "INC-2" {
		t.Fatalf("без ответственного ждёт час от updated_at, с ответственным — по последнему событию: %+v", closed)
	}
}
