package incidents

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/devitex-soft/argus/engine/internal/i18n"
	"github.com/devitex-soft/argus/engine/internal/model"
)

// Язык читается при старте процесса, поэтому английский режим — отдельным запуском.
func TestEnglishInstall(t *testing.T) {
	if !i18n.English() {
		cmd := exec.Command(os.Args[0], "-test.run=^TestEnglishInstall$", "-test.v")
		cmd.Env = append(os.Environ(), "ARGUS_LANG=en")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestEnglishInstall") {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	n := networkCounts{total: 3, checked: 2, listed: 1, notListed: 1, missing: 1, allowed: 1, asCountry: 2}
	ru, en := n.format(networkFormat), n.line()
	if !strings.HasPrefix(en, "IP reputation · events checked: 2 of 3, matches 1") {
		t.Fatalf("строка %q", en)
	}
	// Строки, записанные до смены языка, читаются наравне с новыми.
	for _, line := range []string{ru, en} {
		if got := (&Incident{EventCount: 3, Enrichment: []string{line}}).NetworkContext(); got != line {
			t.Errorf("прочитано %q, записано %q", got, line)
		}
	}
	for _, line := range []string{measurementPrefix + "5 bytes", i18n.T(measurementPrefix) + "5 bytes"} {
		if v, ok := EventMeasurement(line); ok != model.MeasurementUnit("bytes") || ok && v != "5 bytes" {
			t.Errorf("%q → %q %v", line, v, ok)
		}
	}
}
