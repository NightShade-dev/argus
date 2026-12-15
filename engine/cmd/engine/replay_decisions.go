package main

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/devitex-soft/argus/engine/internal/analyst"
	"github.com/devitex-soft/argus/engine/internal/eval"
	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/systemone"
)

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
