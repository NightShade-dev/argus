package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devitex-soft/argus/engine/internal/model"
)

func TestDistinctRejectsInvalidFieldOrThreshold(t *testing.T) {
	// A nil getter skips the distinct predicate in the rolling window.
	// An unknown name must never turn one request into a burst.
	path := filepath.Join(t.TempDir(), "web.yml")
	for _, tc := range []struct{ field, required string }{
		{"http.pth", "4"}, {"object", "-1"}, {"object", "0"},
	} {
		definition := "title: test\nid: test\nlevel: low\ndetection:\n  selection: {action: http.request}\n  threshold: {kind: distinct, field: " + tc.field + ", distinct: " + tc.required + ", window: 2m}\n  condition: selection and threshold\n"
		if err := os.WriteFile(path, []byte(definition), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFile(path); err == nil || !strings.Contains(err.Error(), "threshold") {
			t.Errorf("accepted invalid distinct configuration %v: %v", tc, err)
		}
	}
}

func TestHTTPClientIPNormalizesOnlyKnownAddresses(t *testing.T) {
	get := Getter("http.client_ip")
	if get == nil {
		t.Fatal("missing http.client_ip")
	}
	for src, want := range map[string]string{
		"": "", "-": "", "::": "", "0.0.0.0": "", "::ffff:0.0.0.0": "", "192.0.2.1:42": "", "fe80::a%en0": "",
		"::ffff:c000:0201": "192.0.2.1", "2001:DB8::0001": "2001:db8::1", "192.0.2.1": "192.0.2.1",
	} {
		e := &model.Event{Action: "http.request", SrcIP: src}
		if got := get(e); got != want {
			t.Errorf("%q: %q, want %q", src, got, want)
		}
		e.Action = "auth.login"
		if got := get(e); got != "" {
			t.Errorf("wrong action: %q", got)
		}
	}
}

func TestHTTPPathForDistinctRequests(t *testing.T) {
	get := Getter("http.path")
	if get == nil {
		t.Fatal("missing http.path")
	}
	for _, tc := range []struct{ action, object, path string }{
		{"http.request", "GET /status?attempt=11", "/status"},
		{"http.request", "POST /status?attempt=42", "/status"},
		{"http.attack", "/page#overview", "/page"},
		{"http.attack", "GET https://a.example/docs/?lang=ru", "/docs/"},
		{"http.request", "/a%2fb", "/a%2fb"},
		{"proxy.access", "service.example/page?token=private", "/page"},
		{"proxy.access", "service.example?next=/a", ""},
		{"proxy.access", "/public", "/public"},
		{"http.attack", "GET *", ""},
		{"http.attack", "GET /", "/"},
		{"file.write", "/status", ""},
		{"http.attack", "", ""},
	} {
		e := &model.Event{Action: tc.action, Object: tc.object, Attrs: map[string]string{"http_path": "/forged", "uri": "/forged"}}
		if got := get(e); got != tc.path {
			t.Errorf("%s %q: %q, want %q", tc.action, tc.object, got, tc.path)
		}
	}
}

func TestHTTPClientFamilyDeduplicatesProductVersions(t *testing.T) {
	get := Getter("http.client_family")
	if get == nil {
		t.Fatal("missing http.client_family")
	}
	for ua, want := range map[string]string{
		"curl/8.1": "curl", "CURL/7.12.3": "curl", "Wget/1.2 (linux)": "wget",
		"norma/0.4": "norma", "Python-urllib/3.12": "python", "python-requests/2.30": "python", "python-httpx/0.20": "python",
		"Boto3/1.36 md/foo": "aws", "aws-cli/2.2": "aws",
		"": "", "Mozilla/5.0 (curl/8.0)": "", "fake-curl/8": "", "norma/": "", "curl/8oops": "", "curl/1.2.example": "",
	} {
		e := &model.Event{Action: "proxy.access", Attrs: map[string]string{"user_agent": ua, "http.client_family": "curl"}}
		if got := get(e); got != want {
			t.Errorf("%q: %q, want %q", ua, got, want)
		}
		e.Action = "file.read"
		if got := get(e); got != "" {
			t.Errorf("wrong action: %q", got)
		}
	}
}
