package pull

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/devitex-soft/argus/collector/internal/model"
)

// S3Config — опрос объектного хранилища: Yandex Cloud Audit Trails (экспорт в
// Object Storage), VK Cloud audit logs, любой NDJSON единой схемы в бакете.
type S3Config struct {
	Name      string `yaml:"name"`     // имя источника: cloud.yandex
	Endpoint  string `yaml:"endpoint"` // https://storage.yandexcloud.net | https://hb.vkcs.cloud
	Region    string `yaml:"region"`   // ru-central1
	Bucket    string `yaml:"bucket"`
	Prefix    string `yaml:"prefix"`
	AccessKey string `yaml:"access_key"`
	SecretKey string `yaml:"secret_key"` // ${S3_SECRET_KEY}
	Format    string `yaml:"format"`     // yandex-audit | events (NDJSON единой схемы)
	Interval  string `yaml:"interval"`   // 60s
	StateFile string `yaml:"state_file"` // последний обработанный ключ
}

type S3 struct {
	cfg  S3Config
	http *http.Client
	Emit func(model.Event) error // nil только после подтверждения записи в spool
	// Объект, чтение которого оборвалось: сколько строк уже выдано и сколько было
	// попыток. Пропускаем выданные строки только при том же сильном ETag.
	progress   s3Progress
	retryCount int
	// Skipped — объектов, брошенных из-за битого содержимого (gzip, CRC, строка
	// длиннее 32 МиБ) или после s3MaxAttempts неудачных чтений.
	Skipped atomic.Int64
}

// s3MaxAttempts — сколько раз читать объект, тело которого обрывается посреди:
// дальше он считается битым, курсор идёт дальше. Иначе один испорченный объект
// навсегда останавливал бы чтение бакета. Отказ хранилища на сам GET (403, 5xx,
// сеть) попыткой не считается: это не объект битый, а доступ — повтор без предела,
// как раньше; 404 (объект удалён после листинга) — пропуск.
const s3MaxAttempts = 3

// s3ContentError — ошибка самого содержимого: повтор не поможет.
func s3ContentError(err error) bool {
	return errors.Is(err, gzip.ErrHeader) || errors.Is(err, gzip.ErrChecksum) || errors.Is(err, bufio.ErrTooLong)
}

func NewS3(cfg S3Config, emit func(model.Event) error) *S3 {
	if cfg.Region == "" {
		cfg.Region = "ru-central1"
	}
	if cfg.Format == "" {
		cfg.Format = "events"
	}
	if cfg.Name == "" {
		cfg.Name = "cloud." + cfg.Format
	}
	return &S3{cfg: cfg, http: &http.Client{Timeout: 5 * time.Minute}, Emit: emit}
}

// sign — AWS SigV4 (только стандартная библиотека), достаточно для GET/List.
func (s *S3) sign(req *http.Request, payloadHash string) {
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)
	req.Header.Set("host", req.URL.Host)
	signed := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	var canonHeaders strings.Builder
	for _, h := range signed {
		canonHeaders.WriteString(h + ":" + strings.TrimSpace(req.Header.Get(h)) + "\n")
	}
	// get уже подготовил канонические путь и query. Подписываем тот же
	// request-target, который отправит HTTP-клиент, без повторного escape.
	canonical := strings.Join([]string{req.Method, req.URL.EscapedPath(), req.URL.RawQuery,
		canonHeaders.String(), strings.Join(signed, ";"), payloadHash}, "\n")
	scope := date + "/" + s.cfg.Region + "/s3/aws4_request"
	toSign := strings.Join([]string{"AWS4-HMAC-SHA256", amzDate, scope, hexSHA(canonical)}, "\n")
	k := hmacSHA([]byte("AWS4"+s.cfg.SecretKey), date)
	k = hmacSHA(k, s.cfg.Region)
	k = hmacSHA(k, "s3")
	k = hmacSHA(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA(k, toSign))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.cfg.AccessKey, scope, strings.Join(signed, ";"), sig))
}

func hexSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hmacSHA(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func (s *S3) get(ctx context.Context, path string, query url.Values) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.Endpoint, nil)
	if err != nil {
		return nil, err
	}
	// В ключе S3 значимы и пустые сегменты, и точки. Не используем JoinPath.
	// SigV4 оставляет только unreserved и / в пути, пробел кодирует как %20.
	// QueryEscape кодирует буквальный + как %2B, а буквальный % как %25.
	u := req.URL
	u.Path = strings.TrimRight(u.Path, "/") + "/" + s.cfg.Bucket + path
	u.RawPath = strings.ReplaceAll(strings.ReplaceAll(url.QueryEscape(u.Path), "+", "%20"), "%2F", "/")
	u.RawQuery = strings.ReplaceAll(query.Encode(), "+", "%20")
	s.sign(req, hexSHA(""))
	var resp *http.Response
	if path == "" || s.http.Timeout <= 0 {
		resp, err = s.http.Do(req) // для короткого листинга остаётся общий таймаут
	} else {
		resp, err = s.getObject(req)
	}
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 400))
		resp.Body.Close()
		return nil, &s3StatusError{code: resp.StatusCode, msg: fmt.Sprintf("s3 %s: %s", resp.Status, strings.TrimSpace(string(body)))}
	}
	return resp, nil
}

// Для большого объекта ограничиваем ожидание заголовков и каждого чтения.
// Общий Client.Timeout оборвал бы исправный GET, пока Emit ждёт записи на диск.
func (s *S3) getObject(req *http.Request) (*http.Response, error) {
	client := *s.http
	timeout := client.Timeout
	client.Timeout = 0
	ctx, cancel := context.WithCancelCause(req.Context())
	timer := time.AfterFunc(timeout, func() { cancel(context.DeadlineExceeded) })
	resp, err := client.Do(req.WithContext(ctx))
	timer.Stop()
	if err != nil {
		cancel(nil)
		return nil, err
	}
	resp.Body = &s3Body{ReadCloser: resp.Body, timeout: timeout, timer: timer, cancel: cancel}
	return resp, nil
}

type s3Body struct {
	io.ReadCloser
	timeout time.Duration
	timer   *time.Timer
	cancel  context.CancelCauseFunc
}

func (b *s3Body) Read(p []byte) (int, error) {
	b.timer.Reset(b.timeout)
	defer b.timer.Stop()
	return b.ReadCloser.Read(p)
}

func (b *s3Body) Close() error {
	b.cancel(nil)
	return b.ReadCloser.Close()
}

// s3StatusError — GET объекта не дал тела: ответ хранилища не 200 (нет прав, сбой,
// объекта нет; code — статус) или сетевая ошибка (code 0, err — причина).
type s3StatusError struct {
	code int
	msg  string
	err  error
}

func (e *s3StatusError) Error() string { return e.msg }
func (e *s3StatusError) Unwrap() error { return e.err }

func (e *s3StatusError) isNotFound() bool { return e != nil && e.code == http.StatusNotFound }

type listResult struct {
	Contents []struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		Size         int64  `xml:"Size"`
	} `xml:"Contents"`
	IsTruncated bool `xml:"IsTruncated"`
}

func (s *S3) list(ctx context.Context, startAfter string) (listResult, error) {
	q := url.Values{"list-type": {"2"}, "max-keys": {"1000"}}
	if s.cfg.Prefix != "" {
		q.Set("prefix", s.cfg.Prefix)
	}
	if startAfter != "" {
		q.Set("start-after", startAfter)
	}
	resp, err := s.get(ctx, "", q)
	if err != nil {
		return listResult{}, err
	}
	defer resp.Body.Close()
	var lr listResult
	return lr, xml.NewDecoder(resp.Body).Decode(&lr)
}

func (s *S3) Run(ctx context.Context) {
	if s.cfg.AccessKey == "" || s.cfg.SecretKey == "" || s.cfg.Bucket == "" {
		slog.Warn("s3: access_key/secret_key/bucket не заданы — источник выключен", "name", s.cfg.Name)
		return
	}
	interval, _ := time.ParseDuration(s.cfg.Interval)
	if interval <= 0 {
		interval = time.Minute
	}
	last := s.loadState()
	s.progress = s.loadProgress()
	for ctx.Err() == nil {
		lr, err := s.list(ctx, last)
		if err != nil {
			slog.Warn("s3 list", "name", s.cfg.Name, "err", err)
		} else {
			for _, obj := range lr.Contents {
				if obj.Size == 0 {
					last = obj.Key
					continue
				}
				done, n, err := s.fetchFrom(ctx, obj.Key)
				var st *s3StatusError
				if errors.As(err, &st) && !st.isNotFound() {
					slog.Warn("s3 fetch", "key", obj.Key, "err", err)
					break
				}
				if err != nil && !st.isNotFound() {
					s.progress.Done = done
					// Без надёжного ETag при любом обрыве повторяем объект с начала.
					// Счётчик попыток сохраняем, чтобы битый объект не задержал бакет.
					if !s.progress.strongETag() {
						s.progress.Done = 0
					}
					if ctx.Err() != nil {
						s.saveProgress()
						return
					}
					// Неподтверждённая строка не означает, что объект испорчен.
					// Повторяем её без лимита, ключ и счётчик попыток не двигаем.
					if errors.Is(err, errS3Unconfirmed) {
						s.saveProgress()
						slog.Warn("s3: очередь не подтвердила приём", "key", obj.Key, "err", err)
						break
					}
					if !s3ContentError(err) {
						s.retryCount++
						if s.retryCount < s3MaxAttempts {
							s.saveProgress()
							slog.Warn("s3 fetch: повтор на следующем цикле", "key", obj.Key, "events", n, "attempt", s.retryCount, "err", err)
							break
						}
					}
				}
				if err != nil {
					s.Skipped.Add(1)
					slog.Error("s3: объект прочитан не целиком и пропущен — выданные события остаются, курсор идёт дальше", "name", s.cfg.Name, "key", obj.Key, "events", n, "err", err)
				} else {
					slog.Info("s3 object", "name", s.cfg.Name, "key", obj.Key, "events", n)
				}
				if !s.commitKey(ctx, obj.Key, interval) {
					return
				}
				last = obj.Key
			}
		}
		select {
		case <-time.After(interval):
		case <-ctx.Done():
			return
		}
	}
}

// fetch — все события объекта (без пропуска уже выданных).
func (s *S3) fetch(ctx context.Context, key string) (int, error) {
	_, n, err := s.fetchFrom(ctx, key)
	return n, err
}

var errS3Unconfirmed = errors.New("s3: нет подтверждения записи")

// done — число пройденных непустых строк, n — число подтверждённых в этот раз.
func (s *S3) fetchFrom(ctx context.Context, key string) (done, n int, err error) {
	resp, err := s.get(ctx, "/"+key, nil)
	if err != nil {
		var st *s3StatusError
		if !errors.As(err, &st) {
			err = &s3StatusError{msg: err.Error(), err: err}
		}
		return 0, 0, err
	}
	defer resp.Body.Close()
	// Сверяем версию с самим GET: объект мог смениться после листинга.
	version := s3Progress{Key: key, ETag: resp.Header.Get("ETag")}
	if !version.strongETag() {
		// Меняющийся слабый ETag не даёт ни пропускать строки, ни обнулять попытки.
		version.ETag = ""
	}
	if s.progress.Key != key || s.progress.ETag != version.ETag {
		s.progress = version
		s.retryCount = 0
	}
	skip := s.progress.Done
	// Экспорт в бакет бывает сжатым (*.json.gz): распознаём по магическим байтам,
	// а не по имени ключа — иначе такой объект молча давал бы 0 событий.
	br := bufio.NewReader(resp.Body)
	var body io.Reader = br
	magic, err := br.Peek(2)
	if err != nil && err != io.EOF {
		return skip, 0, err
	}
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return skip, 0, fmt.Errorf("gzip %s: %w", key, err)
		}
		defer gz.Close()
		body = gz
	}
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 1<<20), 32<<20)
	lastEmitted := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		done++
		lastEmitted = false
		if done <= skip {
			continue
		}
		var e model.Event
		var err error
		switch s.cfg.Format {
		case "yandex-audit":
			e, err = ParseYandexAudit([]byte(line))
		default:
			err = json.Unmarshal([]byte(line), &e)
		}
		if err != nil {
			continue
		}
		if e.Source == "" {
			e.Source = s.cfg.Name
		}
		// Происхождение ставит коллектор: peer, peer_cn, scope, transport и
		// ts_original из содержимого объекта не принимаются.
		for k := range model.ProvenanceAttrs {
			delete(e.Attrs, k)
		}
		e.Ensure()
		if ctx.Err() != nil {
			return done - 1, n, ctx.Err()
		}
		if err := s.Emit(e); err != nil {
			return done - 1, n, fmt.Errorf("%w: %w", errS3Unconfirmed, err)
		}
		n++
		lastEmitted = true
	}
	if err := sc.Err(); err != nil {
		// При ошибке чтения Scanner отдаёт обрывок последней строки отдельным токеном:
		// если он не стал событием, следующая попытка должна прочитать эту строку целиком.
		if !lastEmitted && done > skip {
			done--
		}
		return max(done, skip), n, err
	}
	return max(done, skip), n, nil
}

/* ===== Yandex Cloud Audit Trails: одна запись = одна строка JSON =====
   {event_id, event_source, event_type, event_time, authentication{subject_type, subject_name, subject_id},
    authorization{authorized}, resource_metadata{path[]}, request_metadata{remote_address, user_agent},
    event_status, details{...}, ...} */

type yandexAudit struct {
	EventID        string `json:"event_id"`
	EventSource    string `json:"event_source"`
	EventType      string `json:"event_type"`
	EventTime      string `json:"event_time"`
	EventStatus    string `json:"event_status"`
	Authentication struct {
		SubjectType string `json:"subject_type"`
		SubjectName string `json:"subject_name"`
		SubjectID   string `json:"subject_id"`
	} `json:"authentication"`
	Authorization struct {
		Authorized bool `json:"authorized"`
	} `json:"authorization"`
	ResourceMetadata struct {
		Path []struct {
			ResourceType string `json:"resource_type"`
			ResourceID   string `json:"resource_id"`
			ResourceName string `json:"resource_name"`
		} `json:"path"`
	} `json:"resource_metadata"`
	RequestMetadata struct {
		RemoteAddress string `json:"remote_address"`
		UserAgent     string `json:"user_agent"`
	} `json:"request_metadata"`
	Details map[string]any `json:"details"`
}

func ParseYandexAudit(line []byte) (model.Event, error) {
	var a yandexAudit
	if err := json.Unmarshal(line, &a); err != nil || a.EventType == "" {
		return model.Event{}, fmt.Errorf("yandex audit: не запись Audit Trails")
	}
	e := model.Event{
		Source: "cloud.yandex", SourceClass: "k8s", Vendor: "Yandex Cloud", Product: a.EventSource,
		Action:    "yc." + strings.ToLower(strings.TrimPrefix(a.EventType, "yandex.cloud.audit.")),
		ActorName: a.Authentication.SubjectName, SessionID: a.EventID,
		SrcIP: a.RequestMetadata.RemoteAddress, Raw: string(line),
		Attrs: map[string]string{"event_source": a.EventSource, "user_agent": a.RequestMetadata.UserAgent, "subject_id": a.Authentication.SubjectID},
	}
	if t, err := time.Parse(time.RFC3339Nano, a.EventTime); err == nil {
		e.TS = model.FormatTS(t)
	}
	switch a.Authentication.SubjectType {
	case "SERVICE_ACCOUNT":
		e.ActorKind = "service"
	case "YANDEX_PASSPORT_USER_ACCOUNT", "FEDERATED_USER_ACCOUNT":
		e.ActorKind = "user"
	default:
		e.ActorKind = "unknown"
	}
	var path []string
	for _, p := range a.ResourceMetadata.Path {
		path = append(path, p.ResourceType+"/"+firstNonEmpty(p.ResourceName, p.ResourceID))
	}
	e.Object = strings.Join(path, "/")
	switch {
	case !a.Authorization.Authorized:
		e.Outcome, e.Severity = "deny", 6
	case strings.EqualFold(a.EventStatus, "ERROR"):
		e.Outcome, e.Severity = "failure", 3
	default:
		e.Outcome = "success"
	}
	lt := strings.ToLower(a.EventType)
	if strings.Contains(lt, "accessbinding") || strings.Contains(lt, "setaccessbindings") || strings.Contains(lt, "updateaccessbindings") {
		e.Severity = max(e.Severity, 6)
		e.Attrs["iam_change"] = "true"
	}
	if strings.Contains(lt, "delete") {
		e.Severity = max(e.Severity, 5)
	}
	e.Ensure()
	return e, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
