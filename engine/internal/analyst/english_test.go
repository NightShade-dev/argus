package analyst

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/devitex-soft/argus/engine/internal/i18n"
	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/registry"
)

// Классификатор и датасет получают один и тот же текст при любом языке
// установки, а дежурный видит основания на своём языке.
func TestEnglishInstallKeepsModelInput(t *testing.T) {
	if !i18n.English() {
		cmd := exec.Command(os.Args[0], "-test.run=^TestEnglishInstallKeepsModelInput$", "-test.v")
		cmd.Env = append(os.Environ(), "ARGUS_LANG=en")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestEnglishInstallKeepsModelInput") {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	if err := registry.Load("../../.."); err != nil {
		t.Fatal(err)
	}
	r, _ := registry.LookupRule("a41c-net-079")
	if r.Title != r.TitleEN || r.TitleBase == r.TitleEN {
		t.Fatalf("правило %+v", r)
	}
	inc := &incidents.Incident{RuleID: "a41c-net-079", RuleTitle: r.TitleEN, Level: "low", EventCount: 1}
	inc.Enrichment = []string{"edr.process_tree: 3 events in the window"}
	en := LayaState(inc)
	inc.RuleTitle, inc.Enrichment = r.TitleBase, []string{"edr.process_tree: 3 событий за окно"}
	if ru := LayaState(inc); en != ru {
		t.Fatalf("вход зависит от языка:\n%s\n---\n%s", en, ru)
	}
	first, _, _ := strings.Cut(en, "\n")
	if !strings.Contains(first, r.TitleBase) {
		t.Fatalf("строка %q", first)
	}
	if got := localRuleLine(first); got != "Rule: "+r.TitleEN+" (a41c-net-079), level low" {
		t.Fatalf("показано %q", got)
	}
}
