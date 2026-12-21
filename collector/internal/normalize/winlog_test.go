package normalize

import (
	"encoding/json"
	"testing"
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
