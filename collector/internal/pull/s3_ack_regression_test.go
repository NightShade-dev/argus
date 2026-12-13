package pull

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/devitex-soft/argus/collector/internal/model"
)

func ackConfig(t *testing.T, b *resumeBucket) S3Config {
	return S3Config{
		Endpoint: b.srv.URL, Bucket: "bkt", AccessKey: "AK", SecretKey: "SK",
		Interval: "1ms", StateFile: filepath.Join(t.TempDir(), "state"),
	}
}

func TestS3CancelResumesAtFirstUnconfirmedEvent(t *testing.T) {
	for _, tc := range []struct {
		name, tag string
		want      []string
	}{
		{"same", `"v1"`, []string{"a1", "a2"}},
		{"replaced", `"v2"`, []string{"a1", "b1", "b2"}},
		{"missing", "", []string{"a1", "b1", "b2"}},
		{"weak", `W/"v1"`, []string{"a1", "b1", "b2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newResumeBucket(t, map[string][]byte{"obj": ndjson("a", 2)})
			b.serve = func(_ string, attempt int, w http.ResponseWriter) bool {
				if attempt == 1 {
					w.Header().Set("ETag", `"v1"`)
					return false
				}
				w.Header().Set("ETag", tc.tag)
				if tc.tag != `"v1"` {
					_, _ = w.Write(ndjson("b", 2))
					return true
				}
				return false
			}
			cfg := ackConfig(t, b)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			var got []string
			s := NewS3(cfg, func(e model.Event) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				got = append(got, e.Action)
				cancel()
				return nil
			})
			s.Run(ctx)
			if !slices.Equal(got, []string{"a1"}) || s.loadState() != "" {
				t.Fatalf("остановка: действия %v, курсор %q", got, s.loadState())
			}
			restarted := NewS3(cfg, nil)
			events := runUntil(t, restarted, len(tc.want)-1, nil)
			for _, e := range events {
				got = append(got, e.Action)
			}
			if !slices.Equal(got, tc.want) || restarted.loadState() != "obj" {
				t.Fatalf("рестарт: действия %v, курсор %q", got, restarted.loadState())
			}
		})
	}
}

func TestS3QueueFailureNeverSkips(t *testing.T) {
	b := newResumeBucket(t, map[string][]byte{"a": []byte(evA1 + "\n" + evA2 + "\n"), "b": []byte(evB1 + "\n")})
	b.serve = func(_ string, _ int, w http.ResponseWriter) bool {
		w.Header().Set("ETag", `"v1"`)
		return false
	}
	cfg := ackConfig(t, b)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var got []string
	fails := 0
	s := NewS3(cfg, func(e model.Event) error {
		if e.Action == "vm.delete" && fails < s3MaxAttempts+1 {
			fails++
			return errors.New("spool offline")
		}
		got = append(got, e.Action)
		if e.Action == "vm.start" {
			cancel()
		}
		return nil
	})
	s.Run(ctx)
	if !slices.Equal(got, []string{"iam.key.create", "vm.delete", "vm.start"}) || fails != s3MaxAttempts+1 || s.Skipped.Load() != 0 || s.loadState() != "b" {
		t.Fatalf("принято %v, отказов %d, пропущено %d, курсор %q", got, fails, s.Skipped.Load(), s.loadState())
	}
}

func TestS3CursorWriteFailureStopsBeforeNextObject(t *testing.T) {
	m := newS3Mock(t, map[string]string{"a": evA1 + "\n", "b": evB1 + "\n"})
	dir := t.TempDir()
	cfg := m.cfg("qa", "events", "", filepath.Join(dir, "state"))
	cfg.Interval = "30ms"
	// Каталог на месте файла мешает rename даже при запуске от root.
	if err := os.Mkdir(cfg.StateFile, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	var got []string
	s := NewS3(cfg, func(e model.Event) error { got = append(got, e.Action); return nil })
	s.Run(ctx)
	if !slices.Equal(got, []string{"iam.key.create"}) {
		t.Fatalf("до сохранения курсора: %v", got)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("временные файлы: %v, %v", entries, err)
	}
}

func TestS3QueueRetryWithoutVersionReplaysObject(t *testing.T) {
	b := newResumeBucket(t, map[string][]byte{"obj": ndjson("a", 2)})
	b.serve = func(_ string, attempt int, w http.ResponseWriter) bool {
		if attempt == 1 {
			return false
		}
		_, _ = w.Write(ndjson("b", 2))
		return true
	}
	cfg := ackConfig(t, b)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var got []string
	s := NewS3(cfg, func(e model.Event) error {
		if e.Action == "a2" {
			return errors.New("spool offline")
		}
		got = append(got, e.Action)
		if e.Action == "b2" {
			cancel()
		}
		return nil
	})
	s.Run(ctx)
	if !slices.Equal(got, []string{"a1", "b1", "b2"}) || s.loadState() != "obj" {
		t.Fatalf("действия %v, курсор %q", got, s.loadState())
	}
}
