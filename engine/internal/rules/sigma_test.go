package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devitex-soft/argus/engine/internal/model"
)

func sigmaYAML(logsource, detection string) string {
	return "title: t\nid: s-1\nlevel: high\nlogsource:\n    " + logsource + "\ndetection:\n" + detection
}

func sysmon(attrs map[string]string) *model.Event {
	a := map[string]string{"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": "1"}
	for k, v := range attrs {
		a[k] = v
	}
	return &model.Event{Product: "windows", Node: "ws-1", Attrs: a}
}

func TestSigmaMatching(t *testing.T) {
	const enc = `powershell -enc SQBFAFgA`
	for _, c := range []struct {
		name, detection string
		attrs           map[string]string
		want            bool
	}{
		{"без учёта регистра, список — ИЛИ", "    s:\n        Image|endswith: ['\\cmd.exe', '\\pwsh.exe']\n    condition: s\n", map[string]string{"Image": `C:\X\CMD.EXE`}, true},
		{"cased", "    s:\n        Image|endswith|cased: '\\cmd.exe'\n    condition: s\n", map[string]string{"Image": `C:\X\CMD.EXE`}, false},
		{"all — И", "    s:\n        CommandLine|contains|all: ['a1', 'b2']\n    condition: s\n", map[string]string{"CommandLine": "a1 c3"}, false},
		{"слэш в конце значения не экранирует шаблон", "    s:\n        Image|contains: '\\Temp\\'\n    condition: s\n", map[string]string{"Image": `C:\Temp\x.exe`}, true},
		{"шаблоны внутри значения", "    s:\n        Image: 'C:\\\\*\\x?.exe'\n    condition: s\n", map[string]string{"Image": `C:\a\b\x1.exe`}, true},
		{"экранированная звёздочка — символ", "    s:\n        CommandLine: 'a\\*b'\n    condition: s\n", map[string]string{"CommandLine": "axb"}, false},
		{"windash", "    s:\n        CommandLine|contains|windash: ' -urlcache '\n    condition: s\n", map[string]string{"CommandLine": "certutil /URLCACHE x"}, true},
		{"windash: длинное тире", "    s:\n        CommandLine|contains|windash: ' -urlcache '\n    condition: s\n", map[string]string{"CommandLine": "certutil —urlcache x"}, true},
		{"re чувствителен к регистру", "    s:\n        CommandLine|re: 'WHOAMI'\n    condition: s\n", map[string]string{"CommandLine": "whoami"}, false},
		{"re|i", "    s:\n        CommandLine|re|i: 'WHO.MI'\n    condition: s\n", map[string]string{"CommandLine": "whoami"}, true},
		{"wide|base64offset", "    s:\n        CommandLine|wide|base64offset|contains: 'IEX'\n    condition: s\n", map[string]string{"CommandLine": enc}, true},
		{"cidr", "    s:\n        DestinationIp|cidr: '10.0.0.0/8'\n    condition: s\n", map[string]string{"DestinationIp": "10.1.2.3"}, true},
		{"gte", "    s:\n        X|gte: 10\n    condition: s\n", map[string]string{"X": "9"}, false},
		{"exists: false", "    s:\n        X|exists: false\n    condition: s\n", nil, true},
		{"null — поля нет", "    s:\n        X: null\n    condition: s\n", nil, true},
		{"нет поля — нет совпадения", "    s:\n        X|contains: ''\n    condition: s\n", nil, false},
		{"fieldref", "    s:\n        A|fieldref: B\n    condition: s\n", map[string]string{"A": "x", "B": "X"}, true},
		{"neq", "    s:\n        X|neq: a\n    condition: s\n", map[string]string{"X": "b"}, true},
		{"список карт — ИЛИ", "    s:\n        - Image: a\n        - CommandLine: b\n    condition: s\n", map[string]string{"CommandLine": "b"}, true},
		{"ключевые слова", "    keywords: ['mimikatz']\n    condition: keywords\n", map[string]string{"X": "run MimiKatz now"}, true},
		{"not сильнее and, and сильнее or", "    a:\n        X: 1\n    b:\n        X: 2\n    c:\n        X: 3\n    condition: a or b and not c\n", map[string]string{"X": "1"}, true},
		{"скобки", "    a:\n        X: 1\n    b:\n        X: 2\n    condition: not (a or b)\n", map[string]string{"X": "2"}, false},
		{"1 of / all of", "    sel_a:\n        X: 1\n    sel_b:\n        Y: 1\n    filter_x:\n        Z: 1\n    condition: all of sel_* and not 1 of filter_*\n", map[string]string{"X": "1", "Y": "1"}, true},
		{"1 of them", "    a:\n        X: 1\n    b:\n        Y: 1\n    condition: 1 of them\n", map[string]string{"Y": "1"}, true},
		{"2 of them", "    a:\n        X: 1\n    b:\n        Y: 1\n    condition: 2 of them\n", map[string]string{"Y": "1"}, false},
	} {
		r := load(t, sigmaYAML("category: process_creation\n    product: windows", c.detection))
		e := sysmon(c.attrs)
		if got := r.Match(e); got != c.want {
			t.Errorf("%s: %v, ожидалось %v", c.name, got, c.want)
		}
		if got := NewSigmaSet([]*Rule{r}).Any(e); got != c.want { // путь живого движка
			t.Errorf("%s: SigmaSet %v, ожидалось %v", c.name, got, c.want)
		}
	}
}

func TestSigmaLogsource(t *testing.T) {
	const any = "    f:\n        X: null\n    condition: f\n"
	win := func(channel, id string) *model.Event {
		return &model.Event{Product: "windows", Attrs: map[string]string{"Channel": channel, "EventID": id}}
	}
	for _, c := range []struct {
		name, logsource string
		e               *model.Event
		want            bool
	}{
		{"4688 — запуск процесса", "category: process_creation\n    product: windows", win("Security", "4688"), true},
		{"Sysmon 3 — не запуск", "category: process_creation\n    product: windows", win("Microsoft-Windows-Sysmon/Operational", "3"), false},
		{"EventID 1 чужого журнала", "category: process_creation\n    product: windows", win("System", "1"), false},
		{"service: security", "product: windows\n    service: security", win("Security", "4625"), true},
		{"неизвестная служба не ловит всё", "product: windows\n    service: no-such", win("Security", "4625"), false},
		{"другой продукт", "product: windows", &model.Event{Product: "linux", Attrs: map[string]string{}}, false},
		{"служба Linux", "product: linux\n    service: sshd", &model.Event{Product: "sshd", Attrs: map[string]string{}}, true},
		{"веб-сервер", "category: webserver", &model.Event{Action: "proxy.access", SourceClass: "proxy", Attrs: map[string]string{}}, true},
		{"обратный прокси — не исходящий", "category: proxy", &model.Event{Action: "proxy.access", SourceClass: "proxy", Attrs: map[string]string{}}, false},
		{"Squid", "category: proxy", &model.Event{Action: "session.allow", SourceClass: "ngfw", Product: "squid", Attrs: map[string]string{}}, true},
		{"источник назвал себя", "product: aws\n    service: cloudtrail", &model.Event{Product: "aws", Attrs: map[string]string{"service": "cloudtrail"}}, true},
	} {
		if got := load(t, sigmaYAML(c.logsource, any)).Match(c.e); got != c.want {
			t.Errorf("%s: %v, ожидалось %v", c.name, got, c.want)
		}
	}
}

// Правило webserver без изменений работает на access-логах, которые ARGUS уже собирает.
func TestSigmaWebserverOnAccessLog(t *testing.T) {
	r := load(t, sigmaYAML("category: webserver", "    s:\n        cs-method: GET\n        cs-uri-query|contains: '/.git/'\n        sc-status: 200\n    condition: s\n"))
	e := &model.Event{Action: "proxy.access", Object: "shop.example/.git/config", SrcIP: "198.51.100.7", Attrs: map[string]string{"method": "GET", "status": "200"}}
	if !r.Match(e) {
		t.Fatal("правило не сработало на proxy.access")
	}
	if got := Getter(r.GroupBy())(e); !strings.HasPrefix(got, "198.51.100.7") {
		t.Fatalf("инцидент группируется не по адресу клиента: %q", got)
	}
}

func TestSigmaRejectsWhatItCannotRun(t *testing.T) {
	ok := "    s:\n        X: 1\n"
	for name, y := range map[string]string{
		"lookahead":         sigmaYAML("product: windows", "    s:\n        X|re: '(?!a)b'\n    condition: s\n"),
		"expand":            sigmaYAML("product: windows", "    s:\n        X|expand: '%a%'\n    condition: s\n"),
		"агрегация":         sigmaYAML("product: windows", ok+"    condition: s | count() > 5\n"),
		"timeframe":         sigmaYAML("product: windows", ok+"    timeframe: 5m\n    condition: s\n"),
		"нет блока":         sigmaYAML("product: windows", ok+"    condition: s and z\n"),
		"незакрытая скобка": sigmaYAML("product: windows", ok+"    condition: (s\n"),
		"пустой condition":  sigmaYAML("product: windows", ok),
		"пустой logsource":  sigmaYAML("definition: x", ok+"    condition: s\n"),
		"второй документ":   sigmaYAML("product: windows", ok+"    condition: s\n") + "---\ntitle: c\ncorrelation:\n    type: event_count\n",
		"tags строкой":      sigmaYAML("product: windows", ok+"    condition: s\n") + "tags: attack.t1033\n",
		"повтор ключа":      sigmaYAML("product: windows", "    s:\n        X: 1\n        X: 2\n    condition: s\n"),
		"action: global":    "action: global\ntitle: g\nid: g-1\n---\nlogsource:\n    product: windows\n",
		"base64|re":         sigmaYAML("product: windows", "    s:\n        X|base64|re: 'foo'\n    condition: s\n"),
		"fieldref|cased":    sigmaYAML("product: windows", "    s:\n        X|fieldref|cased: Y\n    condition: s\n"),
		"дата без кавычек":  sigmaYAML("product: windows", "    s:\n        X: 2026-01-02\n    condition: s\n"),
		"ключ-число":        sigmaYAML("product: windows", "    s:\n        1: a\n    condition: s\n"),
		"correlation":       "title: c\nid: c-1\ncorrelation:\n    type: event_count\n",
	} {
		p := filepath.Join(t.TempDir(), "r.yml")
		_ = os.WriteFile(p, []byte(y), 0o600)
		_, err := LoadFile(p)
		if err == nil {
			t.Errorf("%s: принято", name)
		} else if got := reasonOf(err); got != ReasonSigma {
			t.Errorf("%s: причина %s (%v)", name, got, err)
		}
	}
}

// Файл с logsource и полями ARGUS остаётся правилом ARGUS.
func TestLogsourceWithThresholdIsArgusRule(t *testing.T) {
	r := load(t, "title: t\nid: a-1\nlevel: low\nlogsource:\n    product: windows\ndetection:\n    selection:\n        action: x\n    threshold:\n        count: 2\n        window: 1m\n    condition: selection and threshold\n")
	if r.Sigma || !r.UsesThreshold() {
		t.Fatalf("%+v", r)
	}
}

// Поля схемы ARGUS в selection — правило ARGUS, logsource в нём пояснение.
func TestLogsourceWithArgusFieldsIsArgusRule(t *testing.T) {
	r := load(t, sigmaYAML("product: linux", "    selection:\n        action: auth.login\n        outcome: failure\n    condition: selection\n"))
	if r.Sigma || !r.Match(&model.Event{Action: "auth.login", Outcome: "failure"}) {
		t.Fatalf("правило ARGUS перестало срабатывать: %+v", r)
	}
}

// Адрес сравнивается с начала пути, как в SigmaHQ, у всех видов HTTP-событий.
func TestSigmaWebURI(t *testing.T) {
	r := load(t, sigmaYAML("category: webserver", "    s:\n        cs-uri-query: '/ui/upload?x=1'\n    condition: s\n"))
	for _, e := range []*model.Event{
		{Action: "proxy.access", Object: "vc.example/ui/upload?x=1"},
		{Action: "http.attack", Object: "POST /ui/upload?x=1"},
		{Action: "http.request", Object: "https://vc.example/ui/upload?x=1"},
	} {
		if !r.Match(e) {
			t.Errorf("нет совпадения: %s", e.Object)
		}
	}
}

// Два клиента одного Squid — два инцидента.
func TestSigmaProxyGroupsByClient(t *testing.T) {
	r := load(t, sigmaYAML("category: proxy", "    s:\n        c-uri|contains: 'evil'\n    condition: s\n"))
	key := func(ip string) string {
		e := &model.Event{Action: "session.allow", SourceClass: "ngfw", Product: "squid", Node: "px", Object: "http://evil.example/a", SrcIP: ip}
		if !r.Match(e) {
			t.Fatal("правило не сработало")
		}
		return Getter(r.GroupBy())(e)
	}
	if a, b := key("10.0.0.5"), key("10.0.0.6"); a == b || !strings.Contains(a, "10.0.0.5") {
		t.Fatalf("ключи: %q и %q", a, b)
	}
}

// Имена полей ECS совпадают с полями ARGUS, но блоки названы по-сигмовски — это Sigma.
func TestSigmaWithECSFields(t *testing.T) {
	r := load(t, sigmaYAML("product: okta", "    selection:\n        event.action: user.login\n    filter_main:\n        source.ip: 10.0.0.1\n    condition: selection and not filter_main\n"))
	if !r.Sigma || !r.Match(&model.Event{Product: "okta", Attrs: map[string]string{"event.action": "user.login"}}) {
		t.Fatalf("%+v", r)
	}
}
