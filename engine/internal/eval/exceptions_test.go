package eval

import (
	"strings"
	"testing"

	"github.com/devitex-soft/argus/engine/internal/model"
	"github.com/devitex-soft/argus/engine/internal/rules"
)

func TestHTTPClientExceptionMatchesIncidentAddress(t *testing.T) {
	const rule = `
title: HTTP request
id: test-http
level: medium
detection:
  selection: {action: http.request}
  threshold: {kind: count, count: 1, window: 10m, group_by: "GROUP"}
  condition: selection and threshold
`
	for _, group := range []string{"http.client_ip, node", "node, http.client_ip", "http.client_ip", "actor.name"} {
		r := mkRule(t, strings.Replace(rule, "GROUP", group, 1))
		for _, addr := range [][2]string{
			{"192.0.2.1", "::ffff:192.0.2.1"},
			{"2001:db8::1", "2001:0DB8:0000:0000::1"},
		} {
			events := []*model.Event{
				{TS: "2026-09-10 10:00:00.000", Node: "portal", Action: "http.request", SrcIP: addr[1], ActorName: "alex"},
				{TS: "2026-09-10 10:00:01.000", Node: "portal", Action: "http.request", SrcIP: "192.0.2.2", ActorName: addr[0]},
			}
			in := Input{Rules: []*rules.Rule{r}, Events: events}
			if before, _ := Evaluate(in); len(before) != 2 {
				t.Fatalf("%s: expected two distinct clients before the exception, got %d", group, len(before))
			}
			in.Exceptions = map[string][]Exception{r.ID: {{Field: "src.ip", Value: addr[0]}}}
			got, _ := Evaluate(in)
			if group == "actor.name" {
				if len(got) != 2 {
					t.Errorf("unrelated rule changed its exact matching semantics")
				}
			} else if len(got) != 1 || got[0].Events[0] != events[1] {
				t.Errorf("%s: expected to exclude %s but keep unrelated login %s, got %d detections", group, addr[1], addr[0], len(got))
			}
		}
	}
}

func TestSanitizeExceptionsWhitelist(t *testing.T) {
	var warned []string
	exc := SanitizeExceptions(map[string][]Exception{
		"r1": {{Field: "src.ip", Value: "203.0.113.9"}, {Field: "severity", Value: "7"}, {Field: "action", Value: "http.attack"}, {Field: "node", Value: ""}},
		"r2": {{Field: "object", Value: "/health"}, {Field: "actor.name", Value: "bot"}},
	}, func(rule, field, value string) { warned = append(warned, rule+":"+field) })
	if len(exc["r1"]) != 1 || exc["r1"][0].Field != "src.ip" || len(exc["r2"]) != 2 {
		t.Fatalf("%+v", exc)
	}
	if len(warned) != 3 {
		t.Fatalf("три отброшенных исключения с предупреждением: %v", warned)
	}
	// defense in depth: excluded тоже игнорирует поля вне whitelist
	e := &model.Event{Severity: 7, Action: "http.attack", SrcIP: "203.0.113.9"}
	if excluded(e, []Exception{{Field: "severity", Value: "7"}}, false) {
		t.Fatal("исключение по severity не должно действовать")
	}
	if !excluded(e, []Exception{{Field: "src.ip", Value: "203.0.113.9"}}, false) {
		t.Fatal("исключение по src.ip действует")
	}
}

// dst.ip — в whitelist наравне с src.ip: консоль его предлагает, движок обязан
// применять, иначе «ложное» по адресу назначения молча не срабатывало бы.
func TestExceptionFieldsIncludeDstIP(t *testing.T) {
	if !ExceptionFieldAllowed("dst.ip") {
		t.Fatal("dst.ip должен быть в whitelist")
	}
	e := &model.Event{SrcIP: "203.0.113.9", DstIP: "198.51.100.5"}
	if !excluded(e, []Exception{{Field: "dst.ip", Value: "198.51.100.5"}}, false) {
		t.Fatal("исключение по dst.ip действует")
	}
	if excluded(e, []Exception{{Field: "dst.ip", Value: "203.0.113.9"}}, false) {
		t.Fatal("dst.ip не должен совпадать с src.ip")
	}
	exc := SanitizeExceptions(map[string][]Exception{"r1": {{Field: "dst.ip", Value: "198.51.100.5"}}}, nil)
	if len(exc["r1"]) != 1 {
		t.Fatalf("sanitize: %+v", exc)
	}
	want := []string{"actor.name", "dst.ip", "node", "object", "src.ip"}
	if got := ExceptionFields(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("ExceptionFields: %v", got)
	}
}
