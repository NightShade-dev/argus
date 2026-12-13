package pull

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devitex-soft/argus/collector/internal/model"
)

// На стороне хранилища проверяем подпись для ожидаемого URI независимо
// от кодировщика клиента. Имена в request-target уже закодированы по SigV4.
func checkS3Signature(t *testing.T, r *http.Request, target string) {
	t.Helper()
	if r.RequestURI != target {
		t.Errorf("request-target %q, want %q", r.RequestURI, target)
	}
	timestamp := r.Header.Get("X-Amz-Date")
	if len(timestamp) != 16 {
		t.Errorf("x-amz-date %q", timestamp)
		return
	}
	path, query, _ := strings.Cut(target, "?")
	const signed = "host;x-amz-content-sha256;x-amz-date"
	empty := sha256.Sum256(nil)
	canonical := fmt.Sprintf("GET\n%s\n%s\nhost:%s\nx-amz-content-sha256:%x\nx-amz-date:%s\n\n%s\n%x", path, query, r.Host, empty, timestamp, signed, empty)
	scope := timestamp[:8] + "/auto/s3/aws4_request"
	key := []byte("AWS4SK")
	for _, part := range []string{timestamp[:8], "auto", "s3", "aws4_request", fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%x", timestamp, scope, sha256.Sum256([]byte(canonical)))} {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(part))
		key = mac.Sum(nil)
	}
	want := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=AK/%s, SignedHeaders=%s, Signature=%x", scope, signed, key)
	if r.Header.Get("Authorization") != want {
		t.Errorf("неверная подпись для %q", target)
	}
}

func TestS3SignedObjectKeys(t *testing.T) {
	keys := map[string]string{
		"a": "a", "a/b": "a/b", "a#b": "a%23b", "a?b": "a%3Fb", "a%2Fb": "a%252Fb", "/a": "/a", "//a//b/": "//a//b/",
		"a/.././b": "a/.././b", "a%": "a%25", "я +@:$;,=~": "%D1%8F%20%2B%40%3A%24%3B%2C%3D~",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/gw/bkt/")
		if key == "/gw/bkt" {
			checkS3Signature(t, r, "/gw/bkt?list-type=2&max-keys=1000&prefix=a%20b%2F&start-after=%2Fa%20b%2B%3F")
			fmt.Fprint(w, "<ListBucketResult/>")
			return
		}
		path, ok := keys[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		checkS3Signature(t, r, "/gw/bkt/"+path)
		fmt.Fprintf(w, `{"action":%q}`+"\n", key)
	}))
	defer srv.Close()
	var action string
	s := NewS3(S3Config{Endpoint: srv.URL + "/gw/", Region: "auto", Bucket: "bkt", Prefix: "a b/", AccessKey: "AK", SecretKey: "SK"}, func(e model.Event) error { action = e.Action; return nil })
	for key := range keys {
		n, err := s.fetch(t.Context(), key)
		if err != nil || n != 1 || action != key {
			t.Errorf("ключ %q вернул %q, строк %d, ошибка %v", key, action, n, err)
		}
	}
	if _, err := s.list(t.Context(), "/a b+?"); err != nil {
		t.Fatal(err)
	}
}

func TestS3KeyCursorRetainsWhitespace(t *testing.T) {
	s := NewS3(S3Config{StateFile: filepath.Join(t.TempDir(), "state")}, nil)
	for _, key := range []string{" a ", "a\n", "a\r\n", "a\t"} {
		if err := s.saveState(key); err != nil {
			t.Fatal(err)
		}
		if got := s.loadState(); got != key {
			t.Errorf("курсор %q, ожидался %q", got, key)
		}
	}
}
