package incidents

import (
	"testing"
	"time"

	"github.com/devitex-soft/argus/engine/internal/eval"
)

// О закрытии узнали при сверке, когда Apply уже присоединил следующую
// сработку к прежнему инциденту. Его LastTS не должен погасить повтор.
func TestReplayAfterLateOperatorClose(t *testing.T) {
	for _, status := range []string{StatusClosed, StatusFalsePositive} {
		t.Run(status, func(t *testing.T) {
			rule := simpleRule("ssh", "high")
			reg := NewRegistry(0, nil)
			old := []eval.Detection{det(rule, "actor", ev(0, "actor", "host"))}
			c, _, _ := reg.Apply(old, tNow)
			reg.Persisted(c)
			op := map[string]Operator{"INC-1": {Status: status, UpdatedAt: tNow.Add(time.Minute).Format(time.DateTime)}}
			newer := []eval.Detection{det(rule, "actor", ev(90, "actor", "host"))}
			now := tNow.Add(2 * time.Minute)
			_, updated, _ := reg.Apply(newer, now)
			if writes := reg.Reconcile(updated, op, nil, now); len(writes) != 0 {
				t.Fatal("закрытый инцидент нельзя перезаписывать")
			}
			if replay := reg.TakeReplay(); len(replay) != 1 || replay[0].Last != newer[0].Last {
				t.Fatal("нет событий для повторной проверки")
			}
			c, _, _ = reg.Apply(newer, now)
			if len(c) != 1 || c[0].IncidentID != "INC-2" {
				t.Fatalf("потеряна первая сработка после %s: %+v", status, c)
			}
			reg.Persisted(c)
			if c, u, _ := reg.Apply(newer, now); len(c)+len(u) != 0 {
				t.Fatal("повтор породил дубль")
			}
		})
	}
}

func TestLateTakeCancelsOnlyTimerClose(t *testing.T) {
	for _, status := range []string{StatusInProgress, StatusWaitingOwner} {
		reg := NewRegistry(0, nil)
		c, _, _ := reg.Apply([]eval.Detection{det(simpleRule("ssh", "high"), "actor", ev(0, "actor", "host"))}, tNow)
		reg.Persisted(c)
		now := tNow.Add(2 * time.Hour)
		closed, _ := reg.Sweep(func(string) AutoClose { return AutoClose{After: time.Hour} }, now)
		if len(closed) != 1 {
			t.Fatal("таймер не сработал")
		}
		op := map[string]Operator{"INC-1": {Status: status, Owner: "operator", Note: "проверка"}}
		if writes := reg.Reconcile(closed, op, map[string]bool{"INC-1": true}, now); len(writes) != 0 || c[0].Status != status || c[0].Owner != "operator" || c[0].Note != "проверка" {
			t.Fatalf("таймер перезаписал решение оператора: %+v", c[0])
		}
		recovery := reg.Close("ssh", "actor", "восстановление", now, now)
		if recovery == nil || len(reg.Reconcile([]*Incident{recovery}, op, map[string]bool{"INC-1": true}, now)) != 1 || recovery.Status != StatusClosed {
			t.Fatal("явное событие восстановления должно закрыть инцидент")
		}
	}
}

func TestLateTakeKeepsUpdateWhenTimerIsCancelled(t *testing.T) {
	for _, escalate := range []bool{false, true} {
		reg := NewRegistry(0, nil)
		rule := simpleRule("ssh", "high")
		c, _, _ := reg.Apply([]eval.Detection{det(rule, "actor", ev(0, "actor", "host"))}, tNow)
		reg.Persisted(c)
		now := tNow.Add(2 * time.Hour)
		d := det(rule, "actor", ev(0, "actor", "host"), ev(30, "actor", "host"))
		_, updated, _ := reg.Apply([]eval.Detection{d}, now)
		closed, escalated := reg.Sweep(func(string) AutoClose { return AutoClose{After: time.Hour, Escalate: escalate} }, now)
		if len(closed)+len(escalated) != 1 || len(updated) != 1 {
			t.Fatal("нужно и обновление, и закрытие таймером")
		}
		op := map[string]Operator{"INC-1": {Status: StatusInProgress, Owner: "operator", Note: "проверка"}}
		automatic := map[string]bool{"INC-1": true}
		writes := reg.Reconcile(updated, op, automatic, now)
		if automatic["INC-1"] || len(writes) != 1 || writes[0].Status != StatusInProgress || writes[0].Owner != "operator" || writes[0].Note != "проверка" || writes[0].LastTS != d.Events[1].TS || writes[0].EventCount != 2 || len(writes[0].Chain) != 2 {
			t.Fatalf("не записано обновление после отмены таймера (escalate=%v): %+v", escalate, writes)
		}
	}
}
