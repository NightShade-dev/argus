package rules

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/devitex-soft/argus/engine/internal/model"
)

// Сверка с набором SigmaHQ (в репозитории его нет — лицензия DRL и размер):
//
//	ARGUS_SIGMA_REPO=<checkout SigmaHQ/sigma> go test ./internal/rules -run SigmaCorpus -v
//
// Каждое правило набора загружается, а записанные события regression_data ловит то
// правило, для которого они записаны.
func TestSigmaCorpus(t *testing.T) {
	repo := os.Getenv("ARGUS_SIGMA_REPO")
	if repo == "" {
		t.Skip("ARGUS_SIGMA_REPO не задан")
	}
	byID := map[string]*Rule{}
	dirs, _ := filepath.Glob(filepath.Join(repo, "rules*"))
	for _, dir := range dirs {
		if !strings.Contains(dir, "placeholder") { // значения %…% подставляет сам пользователь
			rs, rejected, err := LoadEach(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, re := range rejected {
				t.Errorf("отвергнуто %s: %v", re.File, re.Err)
			}
			for _, r := range rs {
				if !r.Sigma {
					t.Errorf("%s: принято за правило ARGUS", r.File)
				}
				byID[r.ID] = r
			}
		}
	}
	cases, hits, other := 0, 0, 0
	_ = filepath.WalkDir(filepath.Join(repo, "regression_data"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.Name() != "info.yml" {
			return err
		}
		var info struct {
			Rule  []struct{ ID string }   `yaml:"rule_metadata"`
			Tests []struct{ Path string } `yaml:"regression_tests_info"`
		}
		raw, _ := os.ReadFile(p)
		if err := yaml.Unmarshal(raw, &info); err != nil || len(info.Rule) == 0 {
			t.Errorf("%s: %v", p, err)
			return nil
		}
		r := byID[info.Rule[0].ID]
		for _, tc := range info.Tests {
			f := filepath.Join(repo, strings.TrimSuffix(tc.Path, ".evtx")+".json")
			events, err := winEvents(f)
			if err != nil {
				t.Logf("пропуск %s: %v", tc.Path, err)
				continue
			}
			cases++
			got := 0
			for _, e := range events {
				if r != nil && r.Match(e) {
					got++
				}
				for _, o := range byID {
					if o != r && o.Match(e) {
						other++
					}
				}
			}
			if got > 0 { // match_count — число сработавших правил, а не событий в записи
				hits++
			} else {
				t.Errorf("%s: правило не сработало (загружено: %v)", tc.Path, r != nil)
			}
		}
		return nil
	})
	t.Logf("правил %d; записей %d, совпали с ожиданием %d; срабатываний других правил %d", len(byID), cases, hits, other)
	if cases == 0 {
		t.Fatal("в regression_data не нашлось записей")
	}
}

func winEvents(path string) ([]*model.Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []*model.Event
	dec := json.NewDecoder(f)
	dec.UseNumber()
	for dec.More() {
		var doc struct {
			Event struct{ System, EventData, UserData map[string]any }
		}
		if err := dec.Decode(&doc); err != nil {
			return nil, err
		}
		e := &model.Event{Product: "windows", Node: fmt.Sprint(doc.Event.System["Computer"]), Attrs: map[string]string{}}
		var flat func(m map[string]any)
		flat = func(m map[string]any) { // как collector/internal/normalize/winlog.go
			for k, v := range m {
				if sub, ok := v.(map[string]any); ok {
					flat(sub)
				} else if v != nil {
					e.Attrs[strings.ReplaceAll(k, " ", "")] = fmt.Sprint(v)
				}
			}
		}
		flat(doc.Event.UserData)
		flat(doc.Event.EventData)
		id := doc.Event.System["EventID"]
		if m, ok := id.(map[string]any); ok {
			id = m["#text"]
		}
		e.Attrs["EventID"], e.Attrs["Channel"] = fmt.Sprint(id), fmt.Sprint(doc.Event.System["Channel"])
		if p, ok := doc.Event.System["Provider"].(map[string]any); ok {
			if a, ok := p["#attributes"].(map[string]any); ok {
				e.Attrs["Provider_Name"] = fmt.Sprint(a["Name"])
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// Стоимость набора SigmaHQ на событии: NetFlow (отбрасывается по product) и запуск процесса.
func BenchmarkSigmaCorpus(b *testing.B) {
	repo := os.Getenv("ARGUS_SIGMA_REPO")
	if repo == "" {
		b.Skip("ARGUS_SIGMA_REPO не задан")
	}
	var rs []*Rule
	dirs, _ := filepath.Glob(filepath.Join(repo, "rules*"))
	for _, dir := range dirs {
		part, _, _ := LoadEach(dir)
		rs = append(rs, part...)
	}
	for name, e := range map[string]*model.Event{
		"netflow": {Source: "netflow", SourceClass: "flow", Action: "flow", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Attrs: map[string]string{"scope": "internal"}},
		"process": {Product: "windows", Attrs: map[string]string{"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": "1",
			"Image": `C:\Program Files\Google\Chrome\Application\chrome.exe`, "ParentImage": `C:\Windows\explorer.exe`, "OriginalFileName": "chrome.exe",
			"CommandLine": `"C:\Program Files\Google\Chrome\Application\chrome.exe" --type=renderer --lang=ru --enable-features=Something`}},
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportMetric(float64(len(rs)), "rules")
			set, events := NewSigmaSet(rs), []*model.Event{e}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				set.Matched(events)
			}
		})
	}
}
