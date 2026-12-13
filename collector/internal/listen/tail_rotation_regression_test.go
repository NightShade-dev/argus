package listen

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestTailRotationDrainsOldDescriptor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(t, os.WriteFile(path, []byte("sync\nold-"), 0600))
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var lines []string
		f := TailFile{Path: path, FromStart: true, Handle: func(s string) { lines = append(lines, s) }}
		go f.Run(ctx)
		tick := func() {
			synctest.Wait()
			time.Sleep(time.Second)
			synctest.Wait()
		}
		tick()
		if !slices.Equal(lines, []string{"sync"}) {
			t.Fatalf("до ротации: %v", lines)
		}
		h, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
		must(t, err)
		_, err = h.WriteString("last\nA\nunfinished")
		must(t, err)
		must(t, h.Close())
		must(t, os.Rename(path, path+".1"))
		must(t, os.WriteFile(path, []byte("B\n\n"), 0600))
		tick()
		tick()
		if !slices.Equal(lines, []string{"sync", "old-last", "A", "B"}) {
			t.Fatalf("после ротации: %v", lines)
		}
		must(t, os.WriteFile(path, []byte("C\n"), 0600))
		tick()
		if !slices.Equal(lines, []string{"sync", "old-last", "A", "B", "C"}) {
			t.Fatalf("после усечения: %v", lines)
		}
	})
}
