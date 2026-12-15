package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/devitex-soft/argus/engine/internal/analyst"
	"github.com/devitex-soft/argus/engine/internal/eval"
	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/model"
	"github.com/devitex-soft/argus/engine/internal/registry"
	"github.com/devitex-soft/argus/engine/internal/rules"
)

func TestARTEXSignalsRemainAdvisoryAndPrivate(t *testing.T) {
	if err := registry.LoadRepo(); err != nil {
		t.Fatal(err)
	}
	rs := mustLoad("../../../rules")
	quiet, err := readNDJSON("../../../fixtures/events/artex-controls.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	if detections := eval.Run(rs, quiet); len(detections) != 0 {
		t.Fatalf("unexpected control detection: %s", detections[0].Rule.ID)
	}
	evs, err := readNDJSON("../../../fixtures/events/artex.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	dets := eval.Run(rs, evs)
	expect := map[string]string{
		"a41c-net-079": "artex-enrich", "a41c-net-080": "Клиент Norma", "a41c-net-081": "общий выход",
		"a41c-net-082": "ARTEX-Assessment", "a41c-file-091": "artex-probe-",
	}
	if len(dets) != len(expect) {
		t.Fatalf("got %d windows", len(dets))
	}
	for _, d := range dets {
		if d.Rule.Respond != nil || d.Rule.AutoClose != "" {
			t.Fatalf("%s would trigger an action", d.Rule.ID)
		}
	}
	created, updated, dropped := incidents.NewRegistry(0, nil).Apply(dets, evs[len(evs)-1].Time())
	if len(created) != len(expect) || len(updated)+len(dropped) != 0 {
		t.Fatal("wrong number of incidents")
	}
	for _, inc := range created {
		reason, ok := expect[inc.RuleID]
		if !ok || inc.Status != incidents.StatusNew {
			t.Fatalf("unexpected case %+v", inc)
		}
		delete(expect, inc.RuleID)
		notes := strings.Join(inc.Enrichment, "\n")
		if !strings.Contains(notes, reason) || strings.Contains(notes, "LAB-09") || strings.Contains(notes, "12345") {
			t.Fatalf("missing or unsafe evidence for %s: %q", inc.RuleID, notes)
		}
		if inc.RuleID == "a41c-net-079" && !strings.Contains(notes, "пропустил 1, отклонил 1") {
			t.Fatal(notes)
		}
		if inc.RuleID == "a41c-net-082" && !strings.Contains(notes, "об отказе 1") {
			t.Fatal(notes)
		}
		live := analyst.LayaState(inc)
		inc.Events = nil // the persisted incident retains its evidence, not the event pointers
		if after := analyst.LayaState(inc); live != after {
			t.Fatalf("unstable input: %q / %q", live, after)
		}
		for _, state := range []string{live, analyst.DecisionState(inc)} {
			for _, secret := range []string{"LAB-09", "artex-enrich", "ARTEX-Assessment", "artex-probe-", "12345", "norma/0.4", "192.0.2.", "2001:db8", "lab-user", ".example", "Основание правила", "/help/"} {
				if strings.Contains(state, secret) {
					t.Fatalf("%s leaks %q", inc.RuleID, secret)
				}
			}
		}
	}
}

// A changed account or another spelling of the source IP must not open a
// second case. Updating the evidence must replace, not append, the old line.
func TestClientIdentityAcrossProxyWindows(t *testing.T) {
	if err := registry.LoadRepo(); err != nil {
		t.Fatal(err)
	}
	rs := mustLoad("../../../rules")
	for _, test := range []struct{ id, ua string }{
		{"a41c-net-082", "ARTEX-Assessment/1.0"}, {"a41c-net-079", "artex-enrich/1.0"}, {"a41c-net-078", "Other/1.0"},
	} {
		reg := incidents.NewRegistry(0, nil)
		windows := func(stamp, src, login, result, node string) []eval.Detection {
			row := &model.Event{TS: "2026-12-01 " + stamp + ".000", Node: node, Source: "proxy.netbird", SourceClass: "proxy", ActorName: login,
				Action: "proxy.access", Outcome: result, SrcIP: src, Attrs: map[string]string{"user_agent": test.ua}}
			if test.id == "a41c-net-078" {
				row.Attrs["src_ip_reputation"] = "listed"
				row.Attrs["src_ip_rep_source"] = "local"
			}
			return eval.Run(rs, []*model.Event{row})
		}
		first, _, _ := reg.Apply(windows("12:00:00", "192.0.2.1", "first", "success", "portal.example"), time.Time{})
		if len(first) != 1 || first[0].RuleID != test.id || first[0].ActorName != "192.0.2.1" {
			t.Fatalf("first %s: %+v", test.id, first)
		}
		first[0].Enrichment = append(first[0].Enrichment, "previous CMDB")
		next := "failure"
		if test.id == "a41c-net-078" {
			next = "success"
		}
		fresh, updates, _ := reg.Apply(windows("12:30:00", "::ffff:c000:201", "second", next, "portal.example"), time.Time{})
		if len(fresh) != 0 || len(updates) != 1 || updates[0].IncidentID != first[0].IncidentID {
			t.Fatal("split by account or address spelling")
		}
		all := strings.Join(updates[0].Enrichment, "\n")
		if !strings.Contains(all, "previous CMDB") || (test.id != "a41c-net-078" && (strings.Count(all, "Основание правила") != 1 || !strings.Contains(all, "об успехе 0, об отказе 1"))) {
			t.Fatal(all)
		}
		newService, _, _ := reg.Apply(windows("12:31:00", "192.0.2.1", "second", "success", "second.example"), time.Time{})
		if len(newService) != 1 {
			t.Fatal("merged unrelated services")
		}
	}
}

func TestReplayCountsEveryWindowBeforeRegistryUpdates(t *testing.T) {
	if err := registry.LoadRepo(); err != nil {
		t.Fatal(err)
	}
	r := mustLoad("../../../rules")
	var events []*model.Event
	for _, stamp := range []string{"10:00:00", "10:03:00", "10:31:00"} {
		events = append(events, &model.Event{TS: "2026-12-01 " + stamp + ".000", SourceClass: "waf", Action: "http.request", Node: "site.example",
			Outcome: "challenge", Attrs: map[string]string{"user_agent": "ARTEX-Assessment/1.0"}})
	}
	dets := eval.Run(r, events)
	if len(dets) != 2 {
		t.Fatalf("wanted two windows, got %d", len(dets))
	}
	buf := new(bytes.Buffer)
	if err := replaySummary(buf, dets); err != nil {
		t.Fatal(err)
	}
	var result map[string]map[string]int
	if err := json.Unmarshal(buf.Bytes(), &result); err != nil || len(result) != 1 || result["a41c-net-082"]["events"] != 3 || result["a41c-net-082"]["windows"] != 2 {
		t.Fatalf("bad counts %q", buf)
	}
	created, updated, _ := incidents.NewRegistry(0, nil).Apply(dets, events[2].Time())
	if len(created) != 1 || len(updated) != 1 || created[0].ActorName != "-" || created[0].EventCount != 1 || !strings.Contains(strings.Join(created[0].Enrichment, " "), "запросил проверку 1") {
		t.Fatalf("unexpected final incident: %+v", created)
	}
	buf.Reset()
	custom := eval.Detection{Rule: &rules.Rule{ID: "private-account"}, Events: events}
	if err := replaySummary(buf, []eval.Detection{custom, custom}); err != nil || buf.String() != "{\"[rule]\":{\"windows\":2,\"events\":3}}\n" {
		t.Fatal(buf.String())
	}
	if err := replaySummary(brokenReplayWriter{}, dets); err == nil {
		t.Fatal("ignored writer failure")
	}
	if rulesTest("../../../rules", []string{"--summary"}) != 2 || rulesTest("../../../rules", []string{"--summary", "--decisions", "--replay", "-"}) != 2 {
		t.Fatal("invalid flag combination")
	}
}
