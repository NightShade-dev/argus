package main

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/devitex-soft/argus/engine/internal/analyst"
	"github.com/devitex-soft/argus/engine/internal/eval"
	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/model"
	"github.com/devitex-soft/argus/engine/internal/registry"
	"github.com/devitex-soft/argus/engine/internal/systemone"
)

// Count before Apply. Multiple disjoint windows can refresh the same open
// incident. Its final evidence then describes only the latest window.
func replaySummary(w io.Writer, detections []eval.Detection) error {
	type hit struct {
		Windows int `json:"windows"`
		Events  int `json:"events"`
	}
	hits := make(map[string]hit)
	seen := make(map[string]map[*model.Event]struct{})
	for _, d := range detections {
		id := d.Rule.ID
		if _, ok := registry.LookupRule(id); !ok {
			id = "[rule]"
		}
		if seen[id] == nil {
			seen[id] = make(map[*model.Event]struct{})
		}
		for _, event := range d.Events {
			seen[id][event] = struct{}{}
		}
		hits[id] = hit{Windows: hits[id].Windows + 1, Events: len(seen[id])}
	}
	return json.NewEncoder(w).Encode(hits)
}

// Only allowlisted model inputs. No operator decisions, attack labels,
// incident IDs or keys from the rule evaluation are exported.
type exerciseDecision struct {
	Origin    string                        `json:"origin"`
	Rule      string                        `json:"rule"`
	Events    uint32                        `json:"events"`
	State     string                        `json:"state"`
	Questions map[string]systemone.Question `json:"questions"`
}

func replayDecisions(w io.Writer, detections []eval.Detection) error {
	var now time.Time
	for _, d := range detections {
		if d.Last.After(now) {
			now = d.Last
		}
	}
	created, _, dropped := incidents.NewRegistry(0, nil).Apply(detections, now)
	if len(dropped) != 0 {
		return fmt.Errorf("не все обнаружения вошли в разбор")
	}
	out := json.NewEncoder(w)
	for _, inc := range created {
		rule, _, _ := analyst.Rule(inc)
		task, q := analyst.ActionQuestion(analyst.IsOps(inc))
		if err := out.Encode(exerciseDecision{Origin: "replay", Rule: rule, Events: inc.EventCount,
			State: analyst.LayaState(inc), Questions: map[string]systemone.Question{task: q}}); err != nil {
			return err
		}
	}
	return nil
}
