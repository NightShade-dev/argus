package pull

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Файл курсора по-прежнему содержит ключ целого объекта. Для возобновления
// прерванного чтения после рестарта отдельно сохраняем подтверждённый префикс.
// При потере этой подсказки объект будет выдан заново, без потери данных.
type s3Progress struct {
	Key  string
	ETag string
	Done int
}

func (s *S3) loadProgress() s3Progress {
	var p s3Progress
	if path := s.cfg.StateFile; path != "" {
		b, err := os.ReadFile(path + ".partial")
		if err == nil && json.Unmarshal(b, &p) == nil && p.strongETag() && p.Done > 0 {
			return p
		}
	}
	return s3Progress{}
}

func (p s3Progress) strongETag() bool {
	return len(p.ETag) > 2 && strings.HasPrefix(p.ETag, `"`) && strings.HasSuffix(p.ETag, `"`)
}

func (s *S3) saveProgress() {
	if s.cfg.StateFile == "" || !s.progress.strongETag() || s.progress.Done <= 0 {
		return
	}
	buf, err := json.Marshal(s.progress)
	if err == nil {
		err = writeCursor(s.cfg.StateFile+".partial", buf)
	}
	if err != nil {
		slog.Warn("s3: не удалось сохранить часть объекта, после рестарта возможен повтор", "name", s.cfg.Name, "err", err)
	}
}

func (s *S3) loadState() string {
	if s.cfg.StateFile == "" {
		return ""
	}
	b, err := os.ReadFile(s.cfg.StateFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("s3: не удалось прочитать курсор, возможен повтор", "name", s.cfg.Name, "err", err)
		return ""
	}
	// В старых файлах допустим один завершающий перевод строки.
	// Остальные пробельные символы входят в ключ, в том числе в начале.
	if key, ok := strings.CutSuffix(string(b), "\r\n"); ok {
		return key
	}
	return strings.TrimSuffix(string(b), "\n")
}

func (s *S3) saveState(key string) error {
	if s.cfg.StateFile == "" {
		return nil
	}
	// Сохраняем значимый завершающий LF, добавляя отдельный разделитель.
	if strings.HasSuffix(key, "\n") {
		key += "\n"
	}
	return writeCursor(s.cfg.StateFile, []byte(key))
}

// Не переходим к следующему объекту и не выдаём строки повторно, пока
// сохраняем позицию после успешно обработанного объекта.
func (s *S3) commitKey(ctx context.Context, key string, interval time.Duration) bool {
	for {
		if err := s.saveState(key); err == nil {
			if s.cfg.StateFile != "" && s.progress.Done > 0 {
				if err := os.Remove(s.cfg.StateFile + ".partial"); err != nil && !errors.Is(err, os.ErrNotExist) {
					slog.Warn("s3: удаление промежуточного курсора", "err", err)
				}
			}
			s.progress = s3Progress{}
			s.retryCount = 0
			return true
		} else {
			slog.Error("s3: не удалось сохранить курсор", "name", s.cfg.Name, "err", err)
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(interval):
		}
	}
}

func writeCursor(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".s3-cursor-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
