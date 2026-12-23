package incidents

import (
	"fmt"
	"github.com/devitex-soft/argus/engine/internal/i18n"
	"net/netip"
	"regexp"
	"strings"

	"github.com/devitex-soft/argus/engine/internal/model"
	"github.com/devitex-soft/argus/engine/internal/registry"
)

// Считаем события, а не разные адреса: запросы с одного IP могут иметь
// разные исходы. Статус HTTP не доказывает блокировку со стороны WAF.
type networkCounts struct {
	checked, total, listed, notListed, stale, missing uint32
	allowed, denied, success, failure, unknown        uint32
	asCountry, proxyCountry                           uint32
}

// В incidents_current нет Events. Эта строка одновременно видна дежурному
// и служит форматом хранения для последующего обезличенного разбора.
const NetworkPrefix = "Репутация IP · "
const networkFormat = NetworkPrefix + "проверено событий %d из %d, совпадений %d, без совпадений %d, устаревшая база %d, нет данных %d. " +
	"Среди совпадений WAF пропустил %d, отклонил %d, прокси сообщил успех %d, отказ %d, исход неизвестен %d. " +
	"Событий со страной AS по IPtoASN %d, с непроверенной отметкой страны от прокси %d. " +
	"Страна сети не определяет местоположение человека. Отсутствие совпадений не гарантирует безопасность."

func (n networkCounts) line() string {
	return n.format(i18n.T(networkFormat))
}

func (n networkCounts) format(layout string) string {
	return fmt.Sprintf(layout, n.checked, n.total, n.listed, n.notListed, n.stale, n.missing,
		n.allowed, n.denied, n.success, n.failure, n.unknown, n.asCountry, n.proxyCountry)
}

var (
	asCountryCode    = regexp.MustCompile(`^[A-Z]{2}$`)
	proxyCountryCode = regexp.MustCompile(`^[A-Za-z]{2}$`)
)

func networkSummary(events []*model.Event) string {
	if n := countNetwork(events); n.total != 0 {
		return n.line()
	}
	return ""
}

func countNetwork(events []*model.Event) (n networkCounts) {
	for _, ev := range events {
		if ev == nil || (ev.Action != "proxy.access" && ev.Action != "http.attack" && ev.Action != "http.request") {
			continue
		}
		n.total++
		proxy := ev.Action == "proxy.access"
		if proxy && proxyCountryCode.MatchString(ev.Attrs["country"]) {
			n.proxyCountry++
		}
		ip, err := netip.ParseAddr(ev.SrcIP)
		if err != nil || ip.Zone() != "" {
			n.missing++
			continue
		}
		if asCountryCode.MatchString(ev.Attrs["src_as_country"]) {
			n.asCountry++
		}
		switch ev.Attrs["src_ip_reputation"] {
		case "stale":
			n.stale++
		case "not_listed":
			n.checked++
			n.notListed++
		case "listed":
			n.checked++
			n.listed++
			switch {
			case !proxy && ev.Outcome == "allow":
				n.allowed++
			case !proxy && ev.Outcome == "deny":
				n.denied++
			case proxy && ev.Outcome == "success":
				n.success++
			case proxy && ev.Outcome == "failure":
				n.failure++
			default:
				n.unknown++
			}
		default:
			n.missing++
		}
	}
	return n
}

// Keep a human-readable basis after the events have left memory. No
// attacker-controlled input (including User-Agent, path, request ID or
// engagement reference) is copied into these persistent lines.
const signalPrefix = "Основание правила · "

func (inc *Incident) ruleSignal() string {
	var reason string
	switch inc.RuleID {
	case "a41c-net-079":
		reason = i18n.T("В начале User-Agent указан продукт artex-enrich с версией. Заголовок задаёт клиент, принадлежность запроса к ARTEX не подтверждена.")
	case "a41c-net-080":
		reason = i18n.T("Клиент Norma получил ответы 401, 403 или 404 на разных путях. Библиотека используется и вне ARTEX.")
	case "a41c-net-081":
		reason = i18n.T("Один адрес получил ответы 401, 403 или 404 с несколькими семействами HTTP-клиентов. Учитывайте общий выход через NAT.")
	case "a41c-net-082":
		reason = i18n.T("User-Agent содержит метку ARTEX-Assessment. Сверьте ID запроса, источник, сервис, время UTC, метод и путь с независимой записью работ. Заголовок не подтверждает разрешение.")
	case "a41c-file-091":
		reason = i18n.T("Успешная запись или создание файла с префиксом artex-probe- и пятизначным номером. Проверьте владельца операции и согласованные работы.")
	default:
		return ""
	}
	if shipped, ok := registry.LookupRule(inc.RuleID); !ok || !shipped.HasTitle(inc.RuleTitle) {
		return ""
	}
	if inc.RuleID == "a41c-file-091" {
		return i18n.T(signalPrefix) + reason
	}
	var allow, deny, challenge, success, failure, other int
	for _, ev := range inc.Events {
		if ev == nil {
			continue
		}
		waf := ev.Action == "http.request" || ev.Action == "http.attack"
		switch {
		case waf && ev.Outcome == "allow":
			allow++
		case waf && ev.Outcome == "deny":
			deny++
		case waf && ev.Outcome == "challenge":
			challenge++
		case ev.Action == "proxy.access" && ev.Outcome == "success":
			success++
		case ev.Action == "proxy.access" && ev.Outcome == "failure":
			failure++
		default:
			other++
		}
	}
	return fmt.Sprintf(i18n.T("%s%s В текущем окне WAF пропустил %d, отклонил %d, запросил проверку %d. Прокси сообщил об успехе %d, об отказе %d. Прочие исходы %d."),
		i18n.T(signalPrefix), reason, allow, deny, challenge, success, failure, other)
}

// При склейке меняется окно событий. Заменяем только свою сводку, сохраняя
// снимки обогащения правила и не меняя срез ранее запланированного разбора.
func (inc *Incident) refreshContext() {
	var lines []string
	if signal := inc.ruleSignal(); signal != "" {
		lines = append(lines, signal)
	}
	if summary := networkSummary(inc.Events); summary != "" {
		lines = append(lines, summary)
	}
	lines = append(lines, eventMeasurements(inc.Events)...)
	for _, line := range inc.Enrichment {
		if !i18n.HasPrefix(line, NetworkPrefix) && !i18n.HasPrefix(line, signalPrefix) && !i18n.HasPrefix(line, measurementPrefix) {
			lines = append(lines, line)
		}
	}
	inc.Enrichment = lines
}

// NetworkContext строит сводку из событий, а при повторном чтении допускает
// только одну каноническую строку со сходящимися счётчиками. Произвольный
// текст обогащения, коды стран и исходные атрибуты в модель не передаются.
// Текст всегда по-русски: вход классификатора и датасета не зависит от языка
// установки.
func (inc *Incident) NetworkContext() string {
	if len(inc.Events) != 0 {
		if n := countNetwork(inc.Events); n.total != 0 {
			return n.format(networkFormat)
		}
		return ""
	}
	var summary string
	for _, line := range inc.Enrichment {
		if !i18n.HasPrefix(line, NetworkPrefix) {
			continue
		}
		n, ok := parseNetwork(line)
		if summary != "" || !ok || n.total > inc.EventCount {
			return ""
		}
		summary = n.format(networkFormat)
	}
	return summary
}

// parseNetwork читает сводку, записанную на любом из двух языков.
func parseNetwork(line string) (n networkCounts, ok bool) {
	if len(line) > 1024 {
		return n, false
	}
	layout := networkFormat
	if !strings.HasPrefix(line, NetworkPrefix) {
		layout = i18n.EN(networkFormat)
	}
	_, err := fmt.Sscanf(line, layout, &n.checked, &n.total, &n.listed, &n.notListed, &n.stale, &n.missing,
		&n.allowed, &n.denied, &n.success, &n.failure, &n.unknown, &n.asCountry, &n.proxyCountry)
	if err != nil || n.total == 0 || n.asCountry > n.total || n.proxyCountry > n.total ||
		uint64(n.listed)+uint64(n.notListed) != uint64(n.checked) ||
		uint64(n.checked)+uint64(n.stale)+uint64(n.missing) != uint64(n.total) ||
		uint64(n.allowed)+uint64(n.denied)+uint64(n.success)+uint64(n.failure)+uint64(n.unknown) != uint64(n.listed) {
		return n, false
	}
	return n, n.format(layout) == line
}

// CanonicalNetworkLine — сводка по-русски, LocalNetworkLine — на языке
// установки; строка другого вида возвращается как есть.
func CanonicalNetworkLine(line string) string {
	if n, ok := parseNetwork(line); ok {
		return n.format(networkFormat)
	}
	return line
}

func LocalNetworkLine(line string) string {
	if n, ok := parseNetwork(line); ok {
		return n.line()
	}
	return line
}
