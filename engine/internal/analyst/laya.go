package analyst

import (
	"context"
	"errors"
	"fmt"
	"github.com/devitex-soft/argus/engine/internal/i18n"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/registry"
	"github.com/devitex-soft/argus/engine/internal/systemone"
)

// LayaState gives each entity its ordinal within this incident. Changing
// the process salt or renaming an entity no longer changes classifier tokens.
// Unlike dataset v2, these inputs need no cross-incident linkage.
func LayaState(inc *incidents.Incident) string {
	return DecisionStateWith(inc, &Pseudonyms{local: make(map[string]map[string]string)})
}

// ActionQuestion is shared with dataset v2. The two tasks have different
// meanings, but both ask for a single typed score, never generated text.
func ActionQuestion(ops bool) (string, systemone.Question) {
	if ops {
		return "ops_act_now", systemone.Question{Type: systemone.Noul, Instructions: "Someone has to act on this alert right now",
			Criteria: map[string]string{"true": "Act now", "false": "Can wait or needs no action"}}
	}
	return "escalate", systemone.Question{Type: systemone.Noul, Instructions: "This incident needs escalation to a senior analyst or the system owner",
		Criteria: map[string]string{"true": "Needs escalation", "false": "The on-call analyst can close it alone"}}
}

func IsOps(inc *incidents.Incident) bool {
	return slices.ContainsFunc(inc.Tags, func(t string) bool { return strings.HasPrefix(t, "ops.") })
}

func (p Profile) checkLaya(selected bool) error {
	if backendName(p) != BackendLaya {
		return nil
	}
	if p.Egress != "deny" || len(p.Allow) > 0 {
		return errors.New(i18n.T("laya: нужны egress deny и пустой allow_hosts"))
	}
	// endpointOK checks that all selected profiles have an endpoint.
	if p.Endpoint == "" {
		return nil
	}
	u, err := url.Parse(p.Endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New(i18n.T("laya: требуется локальный URL System One без данных авторизации, query и fragment"))
	}
	// Dataset export also reads ARGUS_LAYA_ENDPOINT. An unused HTTP URL
	// must not prevent startup. Check opt-in when selecting a live profile.
	if selected && u.Scheme == "http" && !p.AllowPlainHTTP {
		return errors.New(i18n.T("laya: требуется HTTPS или явное разрешение allow_plain_http"))
	}
	return nil
}

// The classifier supplies a score only. Text around it is deliberately fixed
// by ARGUS. The recommendation has no connection to respond or status changes.
type layaBackend struct{}

func (layaBackend) Analyze(ctx context.Context, p Profile, client *http.Client, task, state string) (Verdict, uint32, error) {
	id, q := ActionQuestion(task == "ops_act_now")
	if id != task || !strings.HasPrefix(state, "Rule: ") {
		return Verdict{}, 0, errors.New(i18n.T("laya: неверная задача"))
	}
	c := systemone.Client{Name: "laya", Model: p.Model, Endpoint: p.Endpoint, APIKey: p.APIKey, HTTP: client}
	response, err := c.Decide(ctx, state, map[string]systemone.Question{id: q})
	if err != nil {
		return Verdict{}, 0, err
	}
	revision := strings.TrimSpace(response.Model)
	if !systemone.ReportedRevision(revision) {
		return Verdict{}, 0, errors.New(i18n.T("laya: сервер не подтвердил ревизию модели"))
	}
	score := *response.Answers[id].Noul
	summary := i18n.T("Laya рекомендует передать инцидент старшему аналитику или владельцу сервиса.")
	action := i18n.T("Сверьте события с владельцем сервиса и проверьте, требуются ли меры реагирования.")
	if id == "ops_act_now" {
		summary = i18n.T("Laya рекомендует проверить состояние сервиса прямо сейчас.")
		action = i18n.T("Проверьте доступность сервиса и влияние сбоя на пользователей.")
	}
	if score < 0.5 {
		summary = i18n.T("Laya не предложила повышение приоритета. Нужна проверка дежурного.")
		action = i18n.T("Проверьте события по обычному порядку реагирования.")
	}
	// Reuse only canonical lines from DecisionState, never text from the server.
	first, _, _ := strings.Cut(state, "\n")
	evidence := []string{localRuleLine(first)}
	for line := range strings.SplitSeq(state, "\n") {
		if i18n.HasPrefix(line, incidents.NetworkPrefix) || strings.HasPrefix(line, "Duration: ") {
			evidence = append(evidence, incidents.LocalNetworkLine(line))
		}
	}
	v := Verdict{SummaryRU: fmt.Sprintf(i18n.T("%s Оценка модели %.3f. Это не вероятность взлома."), summary, score),
		Evidence: evidence, FirstAction: action, Confidence: float32(score), modelRevision: revision, layaPositive: score >= 0.5}
	return v, 0, nil
}

var ruleLineRe = regexp.MustCompile(`^Rule: (.*) \(([^()]+)\), level \S+$`)

// localRuleLine shows the shipped rule title in the language of the install:
// the state itself always carries the title from the rule file.
func localRuleLine(line string) string {
	m := ruleLineRe.FindStringSubmatch(line)
	if m == nil {
		return line
	}
	r, ok := registry.LookupRule(m[2])
	if !ok || r.TitleBase != m[1] {
		return line
	}
	return "Rule: " + r.Title + strings.TrimPrefix(line, "Rule: "+m[1])
}

// The model selects urgency, never a command. Offer concrete triage steps
// only for rules recognised by the immutable shipped catalogue.
func layaTriage(inc *incidents.Incident, v *Verdict) {
	if !v.layaPositive || IsOps(inc) {
		return
	}
	id, _, _ := Rule(inc)
	switch id {
	case "a41c-net-078":
		v.FirstAction = i18n.T("Найдите запрос в журнале сервиса. Сверьте результат авторизации, действия после запроса и возможный выход через общий VPN. Одного совпадения со списком недостаточно для блокировки.")
	case "a41c-net-079", "a41c-net-082":
		v.FirstAction = i18n.T("Сверьте ID запроса из журнала WAF, сервис, время UTC, метод и путь с независимой записью согласованных работ. Проверьте результат запроса на самом сервисе.")
	case "a41c-net-080", "a41c-net-081":
		v.FirstAction = i18n.T("Сопоставьте отказы с журналом приложения. Проверьте успешные обращения в том же интервале и исключите общий NAT и штатный мониторинг.")
	case "a41c-file-091":
		v.FirstAction = i18n.T("Сверьте запись файла с аудитом хранилища и журналом входов. Уточните у владельца узла, кто инициировал операцию и согласована ли она.")
	case "a41c-cred-004":
		v.FirstAction = i18n.T("Сверьте в EDR путь и цифровую подпись процесса с согласованными работами на узле. Передайте цепочку событий дежурному по безопасности.")
	}
}
