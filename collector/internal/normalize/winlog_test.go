package normalize

import (
	"encoding/json"
	"testing"

	"github.com/devitex-soft/argus/collector/internal/model"
)

// Один и тот же запуск процесса в четырёх форматах доставки даёт одно событие схемы.
func TestFromWinlogShapes(t *testing.T) {
	for name, raw := range map[string]string{
		"winlogbeat": `{"@timestamp":"2026-10-28T03:01:00.5Z","winlog":{"channel":"Microsoft-Windows-Sysmon/Operational","event_id":"1","computer_name":"ws-1","provider_name":"Microsoft-Windows-Sysmon","event_data":{"Image":"C:\\Windows\\cmd.exe","CommandLine":"cmd /c whoami","User":"CORP\\ivan"}}}`,
		"vector":     `{"timestamp":"2026-10-28T03:01:00.5Z","channel":"Microsoft-Windows-Sysmon/Operational","event_id":1,"computer":"ws-1","provider_name":"Microsoft-Windows-Sysmon","event_data":{"Image":"C:\\Windows\\cmd.exe","CommandLine":"cmd /c whoami","User":"CORP\\ivan"}}`,
		"evtx":       `{"Event":{"System":{"Provider":{"#attributes":{"Name":"Microsoft-Windows-Sysmon"}},"EventID":{"#attributes":{"Qualifiers":0},"#text":1},"TimeCreated":{"#attributes":{"SystemTime":"2026-10-28T03:01:00.5Z"}},"Channel":"Microsoft-Windows-Sysmon/Operational","Computer":"ws-1"},"EventData":{"Image":"C:\\Windows\\cmd.exe","CommandLine":"cmd /c whoami","User":"CORP\\ivan"}}}`,
		"nxlog":      `{"EventTime":"2026-10-28T03:01:00.5Z","Channel":"Microsoft-Windows-Sysmon/Operational","EventID":1,"Hostname":"ws-1","SourceName":"Microsoft-Windows-Sysmon","Image":"C:\\Windows\\cmd.exe","CommandLine":"cmd /c whoami","User":"CORP\\ivan"}`,
	} {
		e, ok := (&Normalizer{}).FromWinlog(json.RawMessage(raw))
		if !ok {
			t.Errorf("%s: не разобрано", name)
			continue
		}
		if e.Action != "process.create" || e.Product != "windows" || e.SourceClass != "edr" || e.Node != "ws-1" ||
			e.ActorName != `CORP\ivan` || e.Object != "cmd /c whoami" || e.TS != "2026-10-28 03:01:00.500" ||
			e.Attrs["Image"] != `C:\Windows\cmd.exe` || e.Attrs["EventID"] != "1" || e.Attrs["Provider_Name"] != "Microsoft-Windows-Sysmon" {
			t.Errorf("%s: %+v", name, e)
		}
	}
}

func TestFromWinlogLogonAndNames(t *testing.T) {
	e, ok := (&Normalizer{}).FromWinlog(json.RawMessage(`{"event_id":4625,"channel":"Security","computer":"dc-1","timestamp":"2026-10-28T03:01:00Z","event_data":{"TargetUserName":"admin","SubjectUserName":"-","IpAddress":"203.0.113.9","IpPort":"50000"}}`))
	if !ok || e.Action != "auth.login" || e.Outcome != "failure" || e.ActorName != "admin" || e.SrcIP != "203.0.113.9" || e.SrcPort != 50000 {
		t.Fatalf("неудачный вход: %v %+v", ok, e)
	}
	e, ok = (&Normalizer{}).FromWinlog(json.RawMessage(`{"Event":{"System":{"EventID":1119,"Channel":"Microsoft-Windows-Windows Defender/Operational"},"EventData":{"Threat Name":"EICAR"},"UserData":{"Op":{"Operation":"x"}}}}`))
	if !ok || e.Attrs["ThreatName"] != "EICAR" || e.Attrs["Operation"] != "x" {
		t.Fatalf("имена полей: %v %+v", ok, e.Attrs)
	}
	e, ok = (&Normalizer{}).FromWinlog(json.RawMessage(`{"event_id":10,"channel":"Microsoft-Windows-Sysmon/Operational","event_data":{"SourceImage":"C:\\Temp\\x.exe","TargetImage":"C:\\Windows\\system32\\lsass.exe"}}`))
	if !ok || e.Action != "process.access" || e.Attrs["name"] != "lsass.exe" || e.Object != `C:\Temp\x.exe` {
		t.Fatalf("доступ к процессу: %v %+v", ok, e)
	}
	for _, bad := range []string{`{"message":"x"}`, `{"event_id":"x","channel":"Security"}`, `{"event_id":1}`, `[]`, `null`, `"s"`} {
		if _, ok := (&Normalizer{}).FromWinlog(json.RawMessage(bad)); ok {
			t.Errorf("принято как событие Windows: %s", bad)
		}
	}
}

func TestFromWinlogUnnamedDataAddressesAndPII(t *testing.T) {
	n := &Normalizer{PIIFields: []string{"Owner"}}
	get := func(s string) model.Event {
		e, ok := n.FromWinlog(json.RawMessage(s))
		if !ok {
			t.Fatalf("не разобрано: %s", s)
		}
		return e
	}
	for _, s := range []string{
		`{"winlog":{"event_id":"1","channel":"Application","event_data":{"param1":"a","param2":"b"}}}`,
		`{"Event":{"System":{"EventID":1,"Channel":"Application"},"EventData":{"Data":{"#text":["a","b"]}}}}`,
		`{"event_id":1,"channel":"Application","event_data":{},"string_inserts":["a","b"]}`,
	} {
		if got := get(s).Attrs["Data"]; got != "a b" {
			t.Errorf("Data = %q: %s", got, s)
		}
	}
	if a := get(`{"winlog":{"event_id":"1","channel":"Application","event_data":{"param1":"","param2":"b"}}}`).Attrs; a["Data"] != " b" {
		t.Errorf("пустой param1 обрывает список: %q", a["Data"])
	}
	if a := get(`{"Event":{"System":{"EventID":1,"Channel":"Application"},"EventData":{"Data":[{"#attributes":{"Name":"Image"},"#text":"a.exe"},{"#text":"b"}]}}}`).Attrs; a["Image"] != "a.exe" || a["Data"] != "b" {
		t.Errorf("именованные Data: %v", a)
	}
	e := get(`{"EventID":3,"Channel":"Microsoft-Windows-Sysmon/Operational","SourceIp":"::ffff:10.1.1.1","DestinationIp":"-","EventTime":"2026-12-20 03:01:00 +0300"}`)
	if e.SrcIP != "10.1.1.1" || e.DstIP != "" || e.TS != "2026-12-20 00:01:00.000" {
		t.Errorf("адреса и время: %q %q %q", e.SrcIP, e.DstIP, e.TS)
	}
	for _, s := range []string{
		`{"EventID":4625,"Channel":"Security","TargetUserName":"ivan@corp.example"}`,
		`{"EventID":4104,"Channel":"Microsoft-Windows-PowerShell/Operational","ScriptBlockText":"mail ivan@corp.example"}`,
		`{"EventID":9,"Channel":"Application","Owner":"ivan@corp.example"}`,
	} {
		if get(s).PII != 1 {
			t.Errorf("ПДн не отмечены: %s", s)
		}
	}
}
