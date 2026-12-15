package normalize

import (
	"fmt"
	"testing"

	"github.com/devitex-soft/argus/collector/internal/parse"
)

// Синтетические JSON-записи аудита. Для детекта важен User-Agent запроса,
// в том числе у разрешённых транзакций без сработавших правил WAF.
func TestWAFAuditUserAgent(t *testing.T) {
	const audit = `{
		"transaction":{
			"client_ip":"192.0.2.41","host_ip":"198.51.100.8",
			"producer":{"connector":"%s"},
			"request":{"method":"POST","uri":"/notes?agent=norma/0.4",
				"headers":%s,"body":"User-Agent: artex-enrich/1.0"},
			"response":{"headers":{"User-Agent":"norma/0.4"}}
		}
	}`
	for _, tc := range []struct {
		name, product, headers, want string
	}{
		{"ModSecurity", "modsecurity",
			`{"Host":"app.example","User-Agent":"artex-enrich/1.0","X-User-Agent":"norma/0.4"}`, "artex-enrich/1.0"},
		{"Coraza", "coraza",
			`{"host":["app.example"],"user-agent":["norma/0.4"],"x-note":["User-Agent: artex-enrich/1.0"]}`, "norma/0.4"},
		{"смешанные заголовки со строкой", "modsecurity",
			`{"Host":"app.example","USER-AGENT":"norma/0.4","X-Notes":["one","two"]}`, "norma/0.4"},
		{"смешанные заголовки с массивом", "coraza",
			`{"host":"app.example","user-agent":["artex-enrich/1.0"]}`, "artex-enrich/1.0"},
		{"другой агент", "modsecurity",
			`{"Host":"app.example","User-Agent":"example/2.0","X-User-Agent":"artex-enrich/1.0"}`, "example/2.0"},
		{"нет заголовка", "coraza",
			`{"host":["app.example"],"x-user-agent":["norma/0.4"],"x-note":["User-Agent: artex-enrich/1.0"]}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := fmt.Sprintf(audit, tc.product, tc.headers)
			w, ok := parse.ParseWAFAudit([]byte(raw))
			if !ok || !w.Final {
				t.Fatal("не разобрана завершённая транзакция аудита")
			}
			e := (&Normalizer{}).FromWAF(w, raw)
			if e.Source != "waf."+tc.product || e.SourceClass != "waf" || e.Action != "http.request" || e.Outcome != "allow" ||
				e.SrcIP != "192.0.2.41" || e.DstIP != "198.51.100.8" {
				t.Fatalf("неверное событие %s %s %s %s %s → %s", e.Source, e.SourceClass, e.Action, e.Outcome, e.SrcIP, e.DstIP)
			}
			got, present := e.Attrs["user_agent"]
			if w.UserAgent != tc.want || got != tc.want || present != (tc.want != "") || e.Attrs["host"] != "app.example" {
				t.Errorf("WAF.UserAgent=%q, attrs=%v, ожидался агент %q", w.UserAgent, e.Attrs, tc.want)
			}
		})
	}
}
