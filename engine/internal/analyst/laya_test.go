package analyst

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/model"
	"github.com/devitex-soft/argus/engine/internal/registry"
	"github.com/devitex-soft/argus/engine/internal/systemone"
)

func TestLayaLocalDecisionPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, task, score string
		hints, shown      bool
	}{
		{"shadow", "escalate", "0.97", false, false},
		{"analyst hint", "escalate", "0.90", true, true},
		{"below quality", "escalate", "0.66", true, false},
		{"no dismissal", "escalate", "0.01", true, false},
		{"rounding cannot escalate", "escalate", "0.499999999", true, false},
		{"exact threshold", "escalate", "0.5", true, true},
		{"devops", "ops_act_now", "1.0", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inc := &incidents.Incident{IncidentID: "INC-18", Status: "new", RuleID: "a41c-net-078", Level: "medium",
				ActorName: "sensitive-account", Node: "sensitive-node", PII: 1, EventCount: 1,
				Similar: []string{"sensitive-note"}, Enrichment: []string{"sensitive-comment"},
				Events: []*model.Event{{Action: "proxy.access", Outcome: "success", SrcIP: "1.1.1.1",
					Attrs: map[string]string{"src_ip_reputation": "listed", "src_as_country": "US", "src_as_org": "private-org"}}}}
			if tc.task == "ops_act_now" {
				inc.Tags = []string{"ops.health"}
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/v1/systemone" || r.Header.Get("Authorization") != "Bearer test" {
					t.Error("wrong endpoint or header")
				}
				var req struct {
					State     string
					Model     string
					Questions map[string]systemone.Question
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Error(err)
				}
				if req.State != LayaState(inc) || !strings.Contains(req.State, "совпадений 1") || strings.Contains(req.State, "sensitive") || strings.Contains(req.State, "1.1.1.1") || strings.Contains(req.State, "private-org") {
					t.Error("bad decision state")
				}
				if req.Model != "fixture-model" || len(req.Questions) != 1 || req.Questions[tc.task].Type != "noul" {
					t.Error("bad question")
				}
				fmt.Fprintf(w, `{"model":"test@abc123","answers":{"%s":{"type":"noul","noul":%s}},"extra":"untrusted response text"}`, tc.task, tc.score)
			}))
			defer srv.Close()
			c := Config{DefaultProfile: "laya", Profiles: map[string]Profile{"laya": {Backend: BackendLaya, Endpoint: srv.URL + "/v1/systemone", APIKey: "test", Model: "fixture-model",
				Egress: "deny", AllowPlainHTTP: true, ShowLayaHints: tc.hints}}}
			if tc.name == "below quality" {
				c.Output.RejectIfConfidenceBelow = .7
			}
			if problems := c.Validate(); len(problems) > 0 {
				t.Fatal(problems)
			}
			result := New(c).Analyze(context.Background(), inc, "", nil)
			if result.Err != nil || result.Shown != tc.shown || result.Model != "test@abc123" || result.ConfidenceKind != "laya_noul" {
				t.Fatalf("bad result: %+v", result)
			}
			if len(result.Verdict.Evidence) != 2 || strings.Contains(result.Verdict.SummaryRU, "untrusted") || inc.Status != "new" || len(result.Verdict.Actions) != 0 {
				t.Fatal("unexpected action or untrusted evidence")
			}
		})
	}
}

func TestLayaConfiguration(t *testing.T) {
	for _, p := range []Profile{
		{Endpoint: "https://127.0.0.1"},
		{Endpoint: "http://127.0.0.1", Egress: "deny"},
		{Endpoint: "https://127.0.0.1", Egress: "deny", Allow: []string{"any"}},
		{Endpoint: "https://127.0.0.1?key=test", Egress: "deny"},
		{Endpoint: "https://a:b@127.0.0.1", Egress: "deny"},
		{Endpoint: "", Egress: "deny"},
		{Endpoint: "  ", Egress: "deny"},
	} {
		p.Backend = BackendLaya
		c := Config{DefaultProfile: "laya", Profiles: map[string]Profile{"laya": p}}
		if len(c.Validate()) == 0 {
			t.Errorf("accepted %+v", p)
		}
		if _, _, err := New(c).Route(&incidents.Incident{}, ""); err == nil {
			t.Errorf("route accepted %+v", p)
		}
	}
}

func TestLayaRejectsUnknownRevisionAndInvalidResponse(t *testing.T) {
	for _, body := range []string{
		`{"model":"laya-rl-agent","answers":{"escalate":{"type":"noul","noul":1}}}`,
		`{"model":"m@456","answers":{"escalate":{"type":"noul","noul":1.1}}}`,
		`{"model":"m@456","answers":{}}`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, body)
		}))
		c := Config{DefaultProfile: "l", Profiles: map[string]Profile{"l": {Backend: BackendLaya, Endpoint: srv.URL, Egress: "deny", AllowPlainHTTP: true, ShowLayaHints: true}}}
		r := New(c).Analyze(t.Context(), &incidents.Incident{}, "", nil)
		srv.Close()
		if r.Err == nil || r.Shown {
			t.Fatalf("invalid response accepted: %+v", r)
		}
	}
}

func TestLayaAliasesAreLocalStableAndPreserveNetworkRelationships(t *testing.T) {
	one := &incidents.Incident{ActorName: "first-user", Node: "host.first"}
	two := &incidents.Incident{ActorName: "second-user", Node: "host.second"}
	if LayaState(one) != LayaState(two) || !strings.Contains(LayaState(one), "Subject: user-1\nNode: host-1") {
		t.Fatal("model input depends on pseudonym identity")
	}
	if DecisionState(one) == DecisionState(two) || DecisionState(one) == LayaState(one) {
		t.Fatal("dataset v2 lost its HMAC identities")
	}
	p := &Pseudonyms{local: make(map[string]map[string]string)}
	for _, tc := range [][2]string{
		{p.User("First"), "user-1"}, {p.User("first"), "user-1"}, {p.User("second"), "user-2"},
		{p.Host("first"), "host-1"}, {p.User("root"), "root"},
		{p.User("10.2.3.4"), "ip-private-1.1"}, {p.IP("10.2.3.5"), "ip-private-1.2"},
		{p.Host("::ffff:10.2.3.4"), "ip-private-1.1"}, {p.IP("10.2.2.5"), "ip-private-2.3"},
		{p.IP("2001:db8:1::1"), "ip-public-3.4"}, {p.IP("2001:db8:1:2::1"), "ip-public-3.5"},
	} {
		if tc[0] != tc[1] {
			t.Errorf("alias %q, want %q", tc[0], tc[1])
		}
	}
}

func TestLayaStateDoesNotDependOnReplayClock(t *testing.T) {
	example := func(start, end string) *incidents.Incident {
		ts := start[11:19]
		return &incidents.Incident{
			FirstTS: start, LastTS: end, EventCount: 2,
			Chain:      []string{chainRow(ts, "lab.sysmon", "unit", "process.access", "user-x")},
			Enrichment: []string{fmt.Sprintf("  %s  %-14s %-22s %s", ts, "edr.test", "access", "user-x")},
		}
	}
	a := example("2026-01-03 23:59:59.899", "2026-01-04 00:00:00.509")
	b := example("2026-12-01 09:30:07.010", "2026-12-01 09:30:07.620")
	input := LayaState(a)
	if input != LayaState(b) || strings.Contains(input, "23:59:59") || !strings.Contains(input, "Duration: 610 ms") {
		t.Fatalf("time of day changed live model input: %s", input)
	}
	if strings.Count(DecisionState(a), "23:59:59") != 2 || strings.Contains(DecisionState(a), "Duration:") {
		t.Fatal("historical dataset format changed")
	}
	b.LastTS = "bad timestamp"
	if strings.Contains(LayaState(b), "Duration:") {
		t.Fatal("invented duration")
	}
}

func TestLayaTriageIsAdvisoryAndLimitedToShippedRules(t *testing.T) {
	if err := registry.LoadRepo(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		rule, want string
		positive   bool
		tags       []string
	}{
		{"a41c-net-078", "результат авторизации", true, nil},
		{"a41c-net-079", "ID запроса", true, nil},
		{"a41c-net-080", "журналом приложения", true, nil},
		{"a41c-net-081", "общий NAT", true, nil},
		{"a41c-net-082", "согласованных работ", true, nil},
		{"a41c-net-082", "unchanged", false, nil},
		{"a41c-file-091", "аудитом хранилища", true, nil},
		{"a41c-cred-004", "цифровую подпись", true, nil},
		{"a41c-cred-004", "unchanged", false, nil},
		{"a41c-net-078", "unchanged", true, []string{"ops.urgent"}},
		{"custom-rule", "unchanged", true, nil},
	} {
		inc := &incidents.Incident{RuleID: tc.rule, Tags: tc.tags, Status: "new"}
		v := Verdict{FirstAction: "unchanged", layaPositive: tc.positive}
		layaTriage(inc, &v)
		if !strings.Contains(v.FirstAction, tc.want) || len(v.Actions) != 0 || inc.Status != "new" {
			t.Fatalf("unexpected triage for %s: %+v", tc.rule, v)
		}
	}
}

// ARGUS_LAYA_ENDPOINT также используется старым dataset export. Наличие
// его HTTP-адреса само по себе не включает Laya для живых разборов.
func TestUnusedLayaDatasetEndpoint(t *testing.T) {
	t.Setenv("ARGUS_ANALYST_PROFILE", "mock")
	t.Setenv("ARGUS_ANALYST_FORCE_PROFILE", "mock")
	t.Setenv("ARGUS_ANALYST_PII_PROFILE", "mock")
	t.Setenv("ARGUS_LAYA_ENDPOINT", "http://laya:8080/v1/systemone")
	t.Setenv("ARGUS_LAYA_PLAIN_HTTP", "")
	cfg, err := LoadConfig("../../argus.analyst.yml")
	if err != nil {
		t.Fatalf("unused dataset endpoint prevented startup: %v", err)
	}
	if name, _, err := New(cfg).Route(&incidents.Incident{}, "laya"); err != nil || name != "mock" {
		t.Fatalf("forced mock: %q, %v", name, err)
	}
	cfg.ForceProfile = ""
	for _, field := range []string{"default", "force", "pii", "rule"} {
		t.Run(field, func(t *testing.T) {
			c := cfg
			inc := &incidents.Incident{}
			var rule string
			switch field {
			case "default":
				c.DefaultProfile = "laya"
			case "force":
				c.ForceProfile = "laya"
			case "pii":
				c.PIIProfile, inc.PII = "laya", 1
			case "rule":
				rule = "laya"
			}
			if field != "rule" && len(c.Validate()) == 0 {
				t.Fatal("selected HTTP endpoint accepted at startup without opt-in")
			}
			if _, _, err := New(c).Route(inc, rule); err == nil {
				t.Fatal("HTTP endpoint accepted at routing without opt-in")
			}
		})
	}
	for _, p := range []Profile{
		{Egress: "allow"},
		{Egress: "deny", Allow: []string{"example"}},
		{Egress: "deny", Endpoint: "http://127.0.0.1?key=test"},
		{Egress: "deny", Endpoint: "ftp://127.0.0.1"},
	} {
		p.Backend = BackendLaya
		cfg.Profiles["laya"] = p
		if len(cfg.Validate()) == 0 {
			t.Errorf("unsafe unused profile accepted: %+v", p)
		}
	}
}
