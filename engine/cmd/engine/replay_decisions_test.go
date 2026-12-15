package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/devitex-soft/argus/engine/internal/eval"
	"github.com/devitex-soft/argus/engine/internal/registry"
)

func TestDecisionReplayIsAnExerciseNotALabel(t *testing.T) {
	if err := registry.LoadRepo(); err != nil {
		t.Fatal(err)
	}
	rs := mustLoad("../../../rules")
	records, err := readNDJSON("../../../fixtures/events/listed-service-access.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	dets := eval.Run(rs, records)
	var buf bytes.Buffer
	if err := replayDecisions(&buf, dets); err != nil {
		t.Fatal(err)
	}
	if err := replayDecisions(io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	if err := replayDecisions(brokenReplayWriter{}, dets); err == nil {
		t.Fatal("lost output error")
	}
	if rulesTest("../../../rules", []string{"--decisions"}) != 2 {
		t.Fatal("required input missing")
	}
	for _, s := range []string{"192.0.2.9", ".example", "INC-", "expected", "labeled_by_human"} {
		if strings.Contains(buf.String(), s) {
			t.Errorf("leaked %q", s)
		}
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 incidents, got %d", len(lines))
	}
	for _, line := range lines {
		var item exerciseDecision
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			t.Fatal(err)
		}
		if item.Origin != "replay" || item.Rule != "a41c-net-078" || item.Questions["escalate"].Type != "noul" || !strings.Contains(item.State, "Репутация IP") {
			t.Errorf("wrong payload: %+v", item)
		}
	}
}

type brokenReplayWriter struct{}

func (brokenReplayWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestDecisionReplayViaStdin(t *testing.T) {
	file, err := os.Open("../../../fixtures/events/recorded-sysmon.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	previous := os.Stdin
	os.Stdin = file
	defer func() { os.Stdin = previous }()
	rows, err := readNDJSON("-")
	if err != nil || len(rows) != 3 || rows[0].Source != "lab.sysmon" {
		t.Fatalf("stdin: %d rows, %v", len(rows), err)
	}
	if _, err := file.Stat(); err != nil {
		t.Fatal("stdin closed by replay")
	}
}
