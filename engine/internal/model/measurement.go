package model

import "strings"

// ObjectAction identifies families where the final part of a path can be
// indistinguishable from a measurement once the event has become display text.
func ObjectAction(action string) bool {
	family, _, _ := strings.Cut(strings.ToLower(action), ".")
	return family == "file" || family == "http" || family == "proxy"
}

// MeasurementUnit is the closed vocabulary accepted by decision models.
func MeasurementUnit(unit string) bool {
	switch unit {
	case "percent", "bytes", "celsius", "seconds", "ms", "count", "bps", "pps", "rpm", "volts", "watts", "hz":
		return true
	}
	return false
}
