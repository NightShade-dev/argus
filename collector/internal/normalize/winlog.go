package normalize

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/devitex-soft/argus/collector/internal/model"
)

// winActions — номера событий Windows, у которых есть имя действия в схеме ARGUS;
// остальные — windows.<EventID>. Ключ — sysmon/<id> или security/<id>.
var winActions = map[string][2]string{
	"sysmon/1": {"process.create", "success"}, "security/4688": {"process.create", "success"},
	"sysmon/3": {"net.connect", "success"}, "sysmon/5": {"process.exit", "success"},
	"sysmon/6": {"driver.load", "success"}, "sysmon/7": {"image.load", "success"},
	"sysmon/8": {"process.inject", "success"}, "sysmon/10": {"process.access", "unknown"},
	"sysmon/11": {"file.create", "success"}, "sysmon/12": {"registry.change", "success"},
	"sysmon/13": {"registry.set", "success"}, "sysmon/14": {"registry.rename", "success"},
	"sysmon/22": {"dns.query", "unknown"}, "sysmon/23": {"file.delete", "success"}, "sysmon/26": {"file.delete", "success"},
	"security/4624": {"auth.login", "success"}, "security/4625": {"auth.login", "failure"},
	"security/4634": {"auth.logout", "success"}, "security/1102": {"audit.clear", "success"},
	"security/4720": {"account.create", "success"}, "security/4726": {"account.delete", "success"},
}

// FromWinlog — событие журнала Windows в JSON. Форматы: Winlogbeat (winlog.*), Vector
// windows_event_log (event_data), выгрузка EVTX (Event.System / Event.EventData) и
// плоская запись NXLog или Fluent Bit. Поля события сохраняют в attrs свои исходные
// имена (Image, CommandLine, …): по ним работают правила Sigma.
func (n *Normalizer) FromWinlog(raw json.RawMessage) (model.Event, bool) {
	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber() // идентификаторы больше 2^53 не должны округляться
	if dec.Decode(&doc) != nil {
		return model.Event{}, false
	}
	obj := func(m map[string]any, key string) map[string]any { v, _ := m[key].(map[string]any); return v }
	str := func(m map[string]any, keys ...string) string {
		for _, k := range keys {
			switch v := m[k].(type) {
			case string:
				if v != "" {
					return v
				}
			case json.Number:
				return v.String()
			case map[string]any: // EventID с Qualifiers, Provider, TimeCreated в выгрузке EVTX
				if t, ok := v["#text"]; ok {
					return fmt.Sprint(t)
				}
			}
		}
		return ""
	}
	a := map[string]string{}
	var id, channel, computer, provider, ts string
	switch {
	case obj(doc, "winlog") != nil:
		w := obj(doc, "winlog")
		id, channel, computer, provider = str(w, "event_id"), str(w, "channel"), str(w, "computer_name"), str(w, "provider_name")
		ts = str(doc, "@timestamp")
		winFields(a, obj(w, "user_data"))
		winFields(a, obj(w, "event_data"))
	case obj(doc, "Event") != nil:
		e := obj(doc, "Event")
		s := obj(e, "System")
		id, channel, computer = str(s, "EventID"), str(s, "Channel"), str(s, "Computer")
		provider = str(obj(obj(s, "Provider"), "#attributes"), "Name")
		ts = str(obj(obj(s, "TimeCreated"), "#attributes"), "SystemTime")
		winFields(a, obj(e, "UserData"))
		winFields(a, obj(e, "EventData"))
	case doc["event_id"] != nil:
		id, channel, computer, provider = str(doc, "event_id"), str(doc, "channel"), str(doc, "computer", "host"), str(doc, "provider_name")
		ts = str(doc, "timestamp")
		winFields(a, obj(doc, "user_data"))
		winFields(a, obj(doc, "event_data"))
		if l, ok := doc["string_inserts"].([]any); ok && len(obj(doc, "event_data")) == 0 {
			winFields(a, map[string]any{"Data": l})
		}
	default:
		id, channel, computer = str(doc, "EventID"), str(doc, "Channel"), str(doc, "Computer", "Hostname")
		provider, ts = str(doc, "ProviderName", "SourceName"), str(doc, "TimeCreated", "EventTime")
		winFields(a, doc)
	}
	if _, err := strconv.ParseUint(id, 10, 32); err != nil || channel == "" {
		return model.Event{}, false
	}
	a["EventID"], a["Channel"] = id, channel
	if a["Data"] == "" { // безымянные поля: у Winlogbeat — param1…, правила ищут их в Data
		var parts []string
		for i := 1; ; i++ {
			p, ok := a["param"+strconv.Itoa(i)]
			if !ok {
				break
			}
			parts = append(parts, p)
		}
		if len(parts) > 0 {
			a["Data"] = strings.Join(parts, "\n")
		}
	}
	if provider != "" {
		a["Provider_Name"] = provider
	}

	service := strings.ToLower(channel)
	if strings.HasPrefix(service, "microsoft-windows-sysmon/") {
		service = "sysmon"
	}
	e := model.Event{Source: "host.windows", SourceClass: "syslog", Vendor: "microsoft", Product: "windows",
		Action: "windows." + id, Outcome: "unknown", Severity: 1, Node: computer, ActorKind: "user", Attrs: a, Raw: string(raw)}
	if service == "sysmon" {
		e.Source, e.SourceClass = "host.sysmon", "edr"
	}
	if act, ok := winActions[service+"/"+id]; ok {
		e.Action, e.Outcome = act[0], act[1]
	}
	if e.Outcome == "failure" {
		e.Severity = 5
	}
	// Кто: у входа — чья учётка, у остального — кто сделал. «-» — пустое поле Windows.
	pick := func(keys ...string) string {
		for _, k := range keys {
			if v := a[k]; v != "" && v != "-" {
				return v
			}
		}
		return ""
	}
	if strings.HasPrefix(e.Action, "auth.") {
		e.ActorName = pick("TargetUserName")
	} else {
		e.ActorName = pick("User", "SourceUser", "SubjectUserName")
	}
	e.SrcIP, e.SrcPort = winAddr(pick("SourceIp", "IpAddress")), port(pick("SourcePort", "IpPort"))
	e.DstIP, e.DstPort = winAddr(a["DestinationIp"]), port(a["DestinationPort"])
	e.Proto = a["Protocol"]
	e.Object = pick("CommandLine", "ProcessCommandLine", "TargetFilename", "TargetObject", "QueryName", "ImageLoaded", "Image", "NewProcessName", "SourceImage")
	if e.Action == "process.access" { // процесс-цель — в attrs.name, как у EDR (правило lsass-access)
		e.Object, a["name"] = a["SourceImage"], a["TargetImage"][strings.LastIndexByte(a["TargetImage"], '\\')+1:]
	}
	t, rawTS := pickTime(ts)
	e.SetTS(t, rawTS)
	if HasPII(e.Object) || HasPII(e.ActorName) || HasPII(a["TargetUserName"]) || HasPII(a["ScriptBlockText"]) || n.detectPII(a) {
		e.PII = 1
	}
	e.Ensure()
	return e, true
}

// winAddr — адрес или пусто: Windows пишет «-», «LOCAL» и IPv4 в виде ::ffff:10.0.0.1.
func winAddr(s string) string {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return ip.Unmap().WithZone("").String()
}

// winFields — скалярные поля в attrs; вложенные (UserData) раскрываются. Пробелы в
// именах Defender («Threat Name») убираются: в Sigma эти поля — ThreatName.
func winFields(a map[string]string, m map[string]any) {
	for k, v := range m {
		switch x := v.(type) {
		case nil:
		case map[string]any:
			if t, ok := x["#text"]; ok { // <Data Name="…">текст</Data>
				winFields(a, map[string]any{k: t})
			} else if k != "#attributes" {
				winFields(a, x)
			}
		case []any:
			parts := make([]string, 0, len(x))
			for _, p := range x {
				item, nested := p.(map[string]any)
				if !nested {
					parts = append(parts, fmt.Sprint(p))
					continue
				}
				// [{"#attributes":{"Name":"Image"},"#text":"a.exe"}, …]
				attr, _ := item["#attributes"].(map[string]any)
				if name, _ := attr["Name"].(string); name != "" {
					winFields(a, map[string]any{name: item["#text"]})
				} else if t, ok := item["#text"]; ok {
					parts = append(parts, fmt.Sprint(t))
				}
			}
			if len(parts) > 0 || len(x) == 0 {
				a[strings.ReplaceAll(k, " ", "")] = strings.Join(parts, "\n")
			}
		default:
			a[strings.ReplaceAll(k, " ", "")] = fmt.Sprint(x)
		}
	}
}
