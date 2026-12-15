package analyst

import (
	"slices"
	"strings"
	"testing"

	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/model"
)

func TestDecisionNetworkContextCountsEvents(t *testing.T) {
	event := func(action, outcome, status string) *model.Event {
		return &model.Event{Action: action, Outcome: outcome, SrcIP: "1.1.1.1", Attrs: map[string]string{
			"src_ip_reputation": status, "country": "ca", "src_as_country": "us",
			"src_as_org": "private_org", "service": "portal.internal", "src_ip_rep_source": "user@example.test",
		}}
	}
	events := []*model.Event{
		event("proxy.access", "success", "listed"),
		event("proxy.access", "failure", "listed"),
		event("http.request", "allow", "listed"),
		event("http.attack", "deny", "listed"),
		event("http.attack", "success", "listed"), // неизвестный для WAF исход
		event("http.attack", "deny", "not_listed"),
		event("http.attack", "deny", "stale"),
		event("http.attack", "allow", "LISTED"),
		event("proxy.access", "success", "listed "),
		event("http.attack", "deny", "listed\nuser@example.test"),
		event("http.attack", "allow", "listed"),
		event("proxy.access", "failure", ""),
		event("other", "success", "listed"),
	}
	events[0].Attrs["src_as_country"] = "DE"
	events[1].Attrs["country"] = "ca\nuser@example.test"
	events[10].SrcIP = "not_an_ip"
	inc := &incidents.Incident{Events: events, EventCount: uint32(len(events))}
	state := DecisionState(inc)
	for _, want := range []string{
		"проверено событий 6 из 12, совпадений 5, без совпадений 1, устаревшая база 1, нет данных 5",
		"WAF пропустил 1, отклонил 1, прокси сообщил успех 1, отказ 1, исход неизвестен 1",
		"со страной AS по IPtoASN 1, с непроверенной отметкой страны от прокси 3",
		"Отсутствие совпадений не гарантирует безопасность",
	} {
		if !strings.Contains(state, want) {
			t.Errorf("нет %q в состоянии %s", want, state)
		}
	}
	for _, secret := range []string{"1.1.1.1", "user@example.test", "DE", "private_org", "portal.internal", "not_an_ip"} {
		if strings.Contains(state, secret) {
			t.Errorf("в состоянии раскрыто поле %q", secret)
		}
	}
	slices.Reverse(events)
	if DecisionState(inc) != state {
		t.Fatal("перестановка событий изменила сводку")
	}
	inc.Events = events[:1]
	if strings.Contains(DecisionState(inc), "Репутация IP") {
		t.Fatal("событие другого типа не должно добавлять контекст входящих запросов")
	}
}

func TestDecisionNetworkContextWhitelist(t *testing.T) {
	inc := &incidents.Incident{EventCount: 1, Events: []*model.Event{{
		Action: "proxy.access", Outcome: "success", SrcIP: "2606:4700:4700::1111",
		Attrs: map[string]string{"src_ip_reputation": "listed"},
	}}}
	valid := inc.NetworkContext()
	if !strings.Contains(valid, "прокси сообщил успех 1") {
		t.Fatalf("нет сводки IPv6: %q", valid)
	}
	inc.Events = nil
	inc.Enrichment = []string{valid}
	if !strings.Contains(buildData(inc, false), valid) || !strings.Contains(DecisionState(inc), valid) {
		t.Fatal("повторный разбор должен видеть сохранённую сводку")
	}
	for _, bad := range [][]string{
		{valid, valid},
		{valid + "\nuser@example.test"},
		{valid + " "},
		{strings.Replace(valid, "из 1", "из 2", 1)},
		{strings.Replace(valid, "совпадений 1", "совпадений 0", 1)},
		{strings.Replace(valid, "успех 1", "успех 01", 1)},
		{strings.Replace(valid, "успех 1", "успех 0", 1)},
		{strings.Replace(valid, "исход неизвестен 0", "исход неизвестен 4294967296", 1)},
		{strings.Replace(valid, "IPtoASN 0", "IPtoASN 2", 1)},
	} {
		inc.Enrichment = bad
		got := DecisionState(inc)
		if strings.Contains(got, "Репутация IP") || strings.Contains(got, "user@example.test") || !strings.Contains(got, "lines omitted") {
			t.Fatalf("невалидная строка принята моделью: %v → %s", bad, got)
		}
	}
}
