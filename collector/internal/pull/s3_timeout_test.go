package pull

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/devitex-soft/argus/collector/internal/model"
)

// Пока Emit ждёт fsync первой строки, HTTP-клиент не читает вторую.
// Проверяем именно потоковый ответ, который ещё нельзя вычитать из буфера.
func TestS3BodyTimeoutExcludesAckWait(t *testing.T) {
	const timeout = 200 * time.Millisecond
	ack := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(ndjson("a", 1))
		w.(http.Flusher).Flush()
		select {
		case <-ack:
			_, _ = w.Write(ndjson("b", 1))
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var got []string
	s := NewS3(S3Config{Endpoint: server.URL, Bucket: "bkt"}, func(e model.Event) error {
		got = append(got, e.Action)
		if len(got) == 1 {
			time.Sleep(2 * timeout)
			close(ack)
		}
		return nil
	})
	s.http.Timeout = timeout
	if _, err := s.fetch(ctx, "obj"); err != nil || !slices.Equal(got, []string{"a1", "b1"}) {
		t.Fatalf("медленное подтверждение прервало GET: %v, %v", got, err)
	}
}

// Заголовки GET, чтение его тела и листинг сохраняют сетевой таймаут.
// Отмена родителя также должна прервать зависший GET до этого срока.
func TestS3RequestDeadlines(t *testing.T) {
	for _, tc := range []string{"headers", "body", "list", "cancel"} {
		t.Run(tc, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc != "headers" {
					w.(http.Flusher).Flush()
				}
				if tc == "cancel" {
					cancel()
				}
				<-r.Context().Done()
			}))
			defer server.Close()
			s := NewS3(S3Config{Endpoint: server.URL, Bucket: "bkt"}, nil)
			if tc != "cancel" {
				s.http.Timeout = 150 * time.Millisecond
			}
			var err error
			if tc == "list" {
				_, err = s.list(ctx, "")
			} else {
				_, err = s.fetch(ctx, "obj")
			}
			want := context.DeadlineExceeded
			if tc == "cancel" {
				want = context.Canceled
			}
			if !errors.Is(err, want) || ctx.Err() == context.DeadlineExceeded {
				t.Fatalf("ожидалось %v, получено %v, контекст %v", want, err, ctx.Err())
			}
		})
	}
}
