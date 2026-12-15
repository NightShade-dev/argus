package incidents

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/devitex-soft/argus/engine/internal/model"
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
	return fmt.Sprintf(networkFormat, n.checked, n.total, n.listed, n.notListed, n.stale, n.missing,
		n.allowed, n.denied, n.success, n.failure, n.unknown, n.asCountry, n.proxyCountry)
}

var (
	asCountryCode    = regexp.MustCompile(`^[A-Z]{2}$`)
	proxyCountryCode = regexp.MustCompile(`^[A-Za-z]{2}$`)
)

func networkSummary(events []*model.Event) string {
	var n networkCounts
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
	if n.total == 0 {
		return ""
	}
	return n.line()
}

// При склейке меняется окно событий. Заменяем только свою сводку, сохраняя
// снимки обогащения правила и не меняя срез ранее запланированного разбора.
func (inc *Incident) refreshNetwork() {
	var lines []string
	if summary := networkSummary(inc.Events); summary != "" {
		lines = append(lines, summary)
	}
	for _, line := range inc.Enrichment {
		if !strings.HasPrefix(line, NetworkPrefix) {
			lines = append(lines, line)
		}
	}
	inc.Enrichment = lines
}

// NetworkContext строит сводку из событий, а при повторном чтении допускает
// только одну каноническую строку со сходящимися счётчиками. Произвольный
// текст обогащения, коды стран и исходные атрибуты в модель не передаются.
func (inc *Incident) NetworkContext() string {
	if len(inc.Events) != 0 {
		return networkSummary(inc.Events)
	}
	var summary string
	for _, line := range inc.Enrichment {
		if !strings.HasPrefix(line, NetworkPrefix) {
			continue
		}
		if summary != "" || len(line) > 1024 {
			return ""
		}
		var n networkCounts
		_, err := fmt.Sscanf(line, networkFormat, &n.checked, &n.total, &n.listed, &n.notListed, &n.stale, &n.missing,
			&n.allowed, &n.denied, &n.success, &n.failure, &n.unknown, &n.asCountry, &n.proxyCountry)
		if err != nil || n.total == 0 || n.total > inc.EventCount || n.asCountry > n.total || n.proxyCountry > n.total ||
			uint64(n.listed)+uint64(n.notListed) != uint64(n.checked) ||
			uint64(n.checked)+uint64(n.stale)+uint64(n.missing) != uint64(n.total) ||
			uint64(n.allowed)+uint64(n.denied)+uint64(n.success)+uint64(n.failure)+uint64(n.unknown) != uint64(n.listed) {
			return ""
		}
		summary = n.line()
		if summary != line {
			return ""
		}
	}
	return summary
}
