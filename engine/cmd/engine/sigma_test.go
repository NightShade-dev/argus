package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/devitex-soft/argus/engine/internal/eval"
	"github.com/devitex-soft/argus/engine/internal/model"
	"github.com/devitex-soft/argus/engine/internal/rules"
)

const sigmaWhoami = `title: whoami
id: 11111111-2222-3333-4444-555555555555
level: medium
logsource:
    category: process_creation
    product: windows
detection:
    s:
        Image|endswith: '\whoami.exe'
    condition: s
`

// Неподдержанное правило Sigma не отключает остальные пользовательские, а событие
// доходит через буфер до сработки; исключение консоли действует и на правило Sigma.
func TestSigmaUserRules(t *testing.T) {
	shipped, user := t.TempDir(), t.TempDir()
	write := func(dir, name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(shipped, "a.yml", "title: a\nid: a-1\nlevel: low\ndetection:\n  selection:\n    action: x\n")
	write(user, "ok.yml", sigmaWhoami)
	write(user, "tags.yml", sigmaWhoami+"tags: attack.t1033\n")
	write(user, "bad.yml", "title: b\nid: b-1\nlogsource:\n  product: windows\ndetection:\n  s:\n    X|re: '(?!a)'\n  condition: s\n")
	rs, rejected, err := ruleSet{shipped: shipped, user: user}.load()
	if err != nil || len(rs) != 2 || len(rejected) != 2 || rejected[0].Reason != rules.ReasonSigma || rejected[1].Reason != rules.ReasonSigma || rejectKey(rejected[0]) != "user/bad.yml" {
		t.Fatalf("набор: %d правил, отказы %v, %v", len(rs), rejected, err)
	}
	ev := func(image string) *model.Event {
		e := &model.Event{TS: "2026-10-28 03:01:00.000", Product: "windows", Node: "ws-1", ActorName: "ivan",
			Attrs: map[string]string{"Channel": "Security", "EventID": "4688", "NewProcessName": image}}
		e.Ensure()
		return e
	}
	events := []*model.Event{ev(`C:\Windows\System32\whoami.exe`), ev(`C:\Windows\explorer.exe`)}
	buf, _ := (&engine{}).ingest(context.Background(), rs, events, nil)
	if len(buf) != 1 {
		t.Fatalf("в буфере %d событий, ожидалось 1", len(buf))
	}
	dets := eval.Run(rs, events)
	if len(dets) != 1 || dets[0].Key != "ws-1" || len(dets[0].Events) != 1 {
		t.Fatalf("сработки: %+v", dets)
	}
	dets, _ = eval.Evaluate(eval.Input{Rules: rs, Events: events, Exceptions: map[string][]eval.Exception{
		"11111111-2222-3333-4444-555555555555": {{Field: "node", Value: "ws-1"}}}})
	if len(dets) != 0 {
		t.Fatalf("исключение не действует: %+v", dets)
	}
}
