package incidents

import (
	"math"
	"strconv"
	"strings"

	"github.com/devitex-soft/argus/engine/internal/i18n"
	"github.com/devitex-soft/argus/engine/internal/model"
)

// Measurements for file and HTTP events are retained separately. The chart
// and chain are human-readable, so parsing a suffix of the object in them
// would treat part of a path as a measured value.
const measurementPrefix = "Измерение события · "

func eventMeasurements(events []*model.Event) []string {
	var lines []string
	for _, e := range events {
		if e == nil || e.Unit == "" || !model.ObjectAction(e.Action) || !model.MeasurementUnit(e.Unit) || math.IsNaN(e.Value) || math.IsInf(e.Value, 0) {
			continue
		}
		lines = append(lines, i18n.T(measurementPrefix)+strconv.FormatFloat(e.Value, 'g', -1, 64)+" "+e.Unit)
		if len(lines) == 12 {
			break
		}
	}
	return lines
}

// Read only the exact format generated from typed Value/Unit fields.
func EventMeasurement(line string) (string, bool) {
	data, ok := i18n.CutPrefix(line, measurementPrefix)
	if !ok || len(data) > 48 {
		return "", false
	}
	value, unit, ok := strings.Cut(data, " ")
	if !ok || !model.MeasurementUnit(unit) {
		return "", false
	}
	n, err := strconv.ParseFloat(value, 64)
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || strconv.FormatFloat(n, 'g', -1, 64) != value {
		return "", false
	}
	return data, true
}
