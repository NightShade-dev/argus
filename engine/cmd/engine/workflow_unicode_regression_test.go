package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/store"
)

func TestWorkflowUnicodeReason(t *testing.T) {
	for _, tc := range []struct {
		name        string
		count, want int
		escaped     bool
	}{
		{"2000 code points with closure label", 2000, http.StatusOK, false},
		{"2000 code points with JSON escapes", 2000, http.StatusOK, true},
		{"2001 code points rejected by workflow", 2001, http.StatusConflict, false},
		{"oversized request rejected before workflow", 9000, http.StatusBadRequest, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, f := labelContractEngine(t, incidents.StatusInProgress, nil)
			reason := strings.Repeat("🟢", tc.count)
			body, err := json.Marshal(workflowRequest{
				Actor: "anna", Role: "analyst", Kind: "status", Status: incidents.StatusFalsePositive,
				Reason: reason, Label: secLabel("false_positive"),
			})
			if err != nil {
				t.Fatal(err)
			}
			payload := string(body)
			if tc.escaped {
				payload = strings.ReplaceAll(payload, "🟢", `\ud83d\udfe2`)
			}
			code, response := do(t, e.handler(), http.MethodPost, "/incidents/INC-4/workflow", e.token, payload)
			if code != tc.want {
				t.Fatalf("%d bytes: HTTP %d, want %d", len(payload), code, tc.want)
			}
			rows := f.rows("incident_state_events")
			if code != http.StatusOK {
				if len(rows) != 0 {
					t.Fatal("rejected transition wrote a state event")
				}
				return
			}
			if len(rows) != 1 {
				t.Fatalf("stored %d events, want one", len(rows))
			}
			for source, raw := range map[string]string{"response": response, "stored event": rows[0]} {
				var event store.IncidentStateEvent
				if err := json.Unmarshal([]byte(raw), &event); err != nil {
					t.Fatalf("%s: %v", source, err)
				}
				if event.Reason != reason {
					t.Fatalf("closure reason changed in %s", source)
				}
			}
		})
	}
}
