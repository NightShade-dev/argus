package notify

import (
	"fmt"
	"github.com/devitex-soft/argus/engine/internal/i18n"
	"sort"
	"strings"
	"sync"
	"time"
)

// PersonalChange — изменение инцидента для личного письма ответственному.
// Все поля — собственные данные ARGUS: номер, заголовок правила, статус,
// фиксированная фраза о сути изменения и имя пользователя консоли. Текст
// событий, причины и заметки сюда не попадают.
type PersonalChange struct {
	IncidentID string
	Title      string // заголовок правила
	Status     string // статус после изменения (код)
	What       string // фиксированная фраза: «назначен вам», «новые события» …
	By         string // кто изменил: пользователь консоли или ARGUS
	Events     uint32 // событий в инциденте после изменения, 0 — не менялось
	// Urgent — действие человека (назначение, снятие): ящик получателя
	// отправляется в течение PersonalDigest.urgent, а не через calm.
	Urgent bool
}

// PersonalMessage — готовое письмо одному сотруднику консоли.
type PersonalMessage struct {
	Recipient string // имя пользователя консоли, адрес ищет вызывающий
	Subject   string
	Body      string
	box       *personalBox // содержимое ящика для Restore при неудаче
}

// PersonalDigest копит изменения по получателю: первое изменение открывает
// ящик, по истечении окна все накопленные изменения уходят одним письмом.
// Окно короткое, если в ящике есть действие человека, и длинное, если только
// работа корреляции (новые события по инциденту приходят каждый цикл).
// Так у одного сотрудника не больше письма в минуту при групповом назначении
// и не больше письма в calm при непрерывно растущем инциденте.
type PersonalDigest struct {
	mu     sync.Mutex
	urgent time.Duration
	calm   time.Duration
	nowFn  func() time.Time
	boxes  map[string]*personalBox
}

// personalMaxItems — потолок инцидентов в одном ящике: дальше только счёт.
const personalMaxItems = 200

// personalShown — сколько инцидентов перечисляется в письме.
const personalShown = 30

type personalBox struct {
	start   time.Time
	urgent  bool
	items   map[string]*personalItem
	order   []string
	dropped map[string]bool // инциденты сверх personalMaxItems
}

type personalItem struct {
	id, title, status string
	events            uint32
	what              []string
	by                []string
}

func NewPersonalDigest(urgent, calm time.Duration) *PersonalDigest {
	if urgent <= 0 {
		urgent = time.Minute
	}
	if calm < urgent {
		calm = urgent
	}
	return &PersonalDigest{urgent: urgent, calm: calm, nowFn: time.Now, boxes: map[string]*personalBox{}}
}

// Add кладёт изменение в ящик получателя.
func (d *PersonalDigest) Add(recipient string, c PersonalChange) {
	if recipient == "" || c.IncidentID == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	b := d.boxes[recipient]
	if b == nil {
		b = &personalBox{start: d.nowFn(), items: map[string]*personalItem{}}
		d.boxes[recipient] = b
	}
	b.urgent = b.urgent || c.Urgent
	it := b.items[c.IncidentID]
	if it == nil {
		if len(b.items) >= personalMaxItems {
			if b.dropped == nil {
				b.dropped = map[string]bool{}
			}
			b.dropped[c.IncidentID] = true
			return
		}
		it = &personalItem{id: c.IncidentID}
		b.items[c.IncidentID] = it
		b.order = append(b.order, c.IncidentID)
	}
	if c.Title != "" {
		it.title = oneLine(c.Title)
	}
	if c.Status != "" {
		it.status = c.Status
	}
	if c.Events > 0 {
		it.events = c.Events
	}
	it.what = appendOnce(it.what, c.What)
	it.by = appendOnce(it.by, c.By)
}

// Flush — письма по ящикам, чьё окно истекло; вызывать каждый цикл движка.
// consoleURL без завершающего «/»; пустой — ссылки в письме нет.
func (d *PersonalDigest) Flush(consoleURL string) []PersonalMessage {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.nowFn()
	var due []string
	for rcpt, b := range d.boxes {
		window := d.calm
		if b.urgent {
			window = d.urgent
		}
		if now.Sub(b.start) >= window {
			due = append(due, rcpt)
		}
	}
	sort.Strings(due)
	out := make([]PersonalMessage, 0, len(due))
	for _, rcpt := range due {
		b := d.boxes[rcpt]
		delete(d.boxes, rcpt)
		out = append(out, b.message(rcpt, consoleURL))
	}
	return out
}

// Restore возвращает недоставленное письмо в ящик получателя (лимит, ошибка
// SMTP): изменения не теряются, повтор — не раньше чем через окно urgent.
// Если за время отправки накопились новые изменения, старые сливаются с ними.
func (d *PersonalDigest) Restore(m PersonalMessage) {
	old := m.box
	if old == nil || m.Recipient == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.nowFn()
	cur := d.boxes[m.Recipient]
	if cur == nil {
		old.start, old.urgent = now, true
		d.boxes[m.Recipient] = old
		return
	}
	cur.urgent, cur.start = true, now // повтор — через окно от неудачной попытки
	for _, id := range old.order {
		prev := old.items[id]
		it := cur.items[id]
		if it == nil {
			if len(cur.items) >= personalMaxItems {
				if cur.dropped == nil {
					cur.dropped = map[string]bool{}
				}
				cur.dropped[id] = true
				continue
			}
			cur.items[id] = prev
			cur.order = append(cur.order, id)
			continue
		}
		// Свежие статус и счётчик — из нового ящика, суть и авторы — по порядку.
		it.what = mergeOnce(prev.what, it.what)
		it.by = mergeOnce(prev.by, it.by)
		if it.title == "" {
			it.title = prev.title
		}
	}
	for id := range old.dropped {
		if cur.items[id] == nil {
			if cur.dropped == nil {
				cur.dropped = map[string]bool{}
			}
			cur.dropped[id] = true
		}
	}
}

func mergeOnce(first, second []string) []string {
	out := append([]string(nil), first...)
	for _, v := range second {
		out = appendOnce(out, v)
	}
	return out
}

func (b *personalBox) message(rcpt, consoleURL string) PersonalMessage {
	total := len(b.order) + len(b.dropped)
	var subject string
	if total == 1 {
		it := b.items[b.order[0]]
		subject = fmt.Sprintf("[ARGUS] %s: %s", it.id, strings.Join(it.what, ", "))
	} else {
		subject = fmt.Sprintf(i18n.T("[ARGUS] изменения по %d инцидентам, где вы ответственный"), total)
	}
	var sb strings.Builder
	sb.WriteString(i18n.T("Изменения по инцидентам, где вы ответственный (или были им до изменения).\n"))
	for i, id := range b.order {
		if i == personalShown {
			break
		}
		it := b.items[id]
		sb.WriteString("\n")
		sb.WriteString(it.id)
		if it.title != "" {
			sb.WriteString(" · " + it.title)
		}
		sb.WriteString("\n  " + strings.Join(it.what, "; "))
		if it.events > 0 {
			fmt.Fprintf(&sb, i18n.T("; событий всего: %d"), it.events)
		}
		sb.WriteString("\n")
		if it.status != "" {
			sb.WriteString(i18n.T("  статус: ") + StatusText(it.status))
		}
		if len(it.by) > 0 {
			sb.WriteString(i18n.T(" · изменил: ") + strings.Join(it.by, ", "))
		}
		sb.WriteString("\n")
		if consoleURL != "" {
			sb.WriteString("  " + consoleURL + "/incidents/" + it.id + "\n")
		}
	}
	if rest := total - min(len(b.order), personalShown); rest > 0 {
		fmt.Fprintf(&sb, i18n.T("\nи ещё %d — откройте очередь «Мои» в консоли.\n"), rest)
	}
	return PersonalMessage{Recipient: rcpt, Subject: subject, Body: sb.String(), box: b}
}

var statusText = map[string]string{
	"new": i18n.T("новый"), "in_progress": i18n.T("в работе"), "waiting_owner": i18n.T("ждёт ответственного"),
	"escalated": i18n.T("эскалирован"), "observing": i18n.T("наблюдение"), "closed": i18n.T("закрыт"),
	"false_positive": i18n.T("ложное срабатывание"),
}

// StatusText — подпись статуса для письма; неизвестный код — как есть.
func StatusText(code string) string {
	if t, ok := statusText[code]; ok {
		return t
	}
	return code
}

func appendOnce(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// Pending — получатели с непустым ящиком (для метрик и тестов).
func (d *PersonalDigest) Pending() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.boxes))
	for rcpt := range d.boxes {
		out = append(out, rcpt)
	}
	sort.Strings(out)
	return out
}
