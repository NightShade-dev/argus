package reputation

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"
	"time"
)

// DB publishes only complete snapshots. Watch is the sole writer.
type DB struct {
	path   string
	maxAge time.Duration
	table  atomic.Pointer[Table]
	last   os.FileInfo
}

func (db *DB) Table() *Table {
	if db == nil {
		return nil
	}
	return db.table.Load()
}

// LoadFile is also used by the standalone validator before an atomic rename.
func LoadFile(path string, now time.Time, maxAge time.Duration) (*Table, os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, nil, fmt.Errorf("ожидался обычный файл до %d байт", maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	t, err := Parse(f, info.ModTime(), now, maxAge)
	if err != nil {
		return nil, nil, err
	}
	after, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !same(info, after) {
		return nil, nil, fmt.Errorf("файл изменён при чтении")
	}
	return t, info, nil
}

func same(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func (t *Table) Fresh(now time.Time) bool {
	for _, f := range []*family{&t.v4, &t.v6} {
		if len(f.prefixes) > 0 && !now.Before(f.expires) {
			return false
		}
	}
	return true
}

func (db *DB) reload(now time.Time) error {
	info, err := os.Lstat(db.path)
	if err != nil {
		return err
	}
	if same(info, db.last) {
		return nil
	}
	t, info, err := LoadFile(db.path, now, db.maxAge)
	if err != nil {
		return err
	}
	if old := db.Table(); old != nil {
		if !t.Fresh(now) {
			return fmt.Errorf("новый файл просрочен")
		}
		if t.source == "drop" && old.source == "drop" && (t.v4.expires.Before(old.v4.expires) || t.v6.expires.Before(old.v6.expires)) {
			return fmt.Errorf("дата DROP старше загруженной")
		}
	}
	db.table.Store(t)
	db.last = info
	slog.Info("ip reputation: список загружен", "source", t.Source(), "prefixes", t.Rows(), "fresh", t.Fresh(now))
	return nil
}

// Open tolerates a missing initial file. Late or corrupt updates do not
// disrupt ingestion. Each lookup independently enforces the expiration time.
func Open(ctx context.Context, path string, maxAge, every time.Duration) *DB {
	db := &DB{path: path, maxAge: maxAge}
	refresh := func() {
		if err := db.reload(time.Now()); err != nil {
			slog.Warn("ip reputation: список не обновлён", "path", path, "err", err)
		}
	}
	refresh()
	go func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refresh()
			}
		}
	}()
	return db
}
