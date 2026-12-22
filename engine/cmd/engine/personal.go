package main

import (
	"context"
	"errors"
	"github.com/devitex-soft/argus/engine/internal/i18n"
	"log/slog"
	"net/mail"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/notify"
)

// Личные уведомления ответственному: письмо через тот же SMTP, что и общий
// канал, на адрес из профиля пользователя консоли (console_user_contacts).
// Уходят при изменении инцидента, сделанном не самим ответственным:
// назначение, передача, снятие, автозакрытие и автоэскалация, новые события
// от корреляции. Снятому и новому ответственному — каждому своё.
const (
	personalUrgentWindow = time.Minute      // действие человека: письмо в течение минуты
	personalCalmWindow   = 15 * time.Minute // только корреляция: не чаще письма в 15 минут
	personalPerMinute    = 10               // свой лимит писем, общий канал SOC не страдает
	personalContactsTTL  = time.Minute      // адреса перечитываются не чаще раза в минуту
	engineActor          = "ARGUS"
)

type personalNotifier struct {
	mail    *notify.Email
	digest  *notify.PersonalDigest
	console string // ARGUS_CONSOLE_URL без «/» в конце
	load    func(context.Context) (map[string]string, error)

	mu       sync.Mutex
	contacts map[string]string // nil — адреса ещё ни разу не прочитаны
	loadedAt time.Time
	sending  atomic.Bool // идёт отправка: следующий цикл её не дублирует
}

func newPersonalNotifier(mail *notify.Email, consoleURL string, load func(context.Context) (map[string]string, error)) *personalNotifier {
	if mail == nil || load == nil {
		return nil
	}
	return &personalNotifier{
		mail: mail, load: load,
		digest:  notify.NewPersonalDigest(personalUrgentWindow, personalCalmWindow),
		console: strings.TrimRight(strings.TrimSpace(consoleURL), "/"),
	}
}

// emails — адреса с кэшем; при ошибке чтения остаётся прежний снимок.
func (p *personalNotifier) emails(ctx context.Context) map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.contacts != nil && time.Since(p.loadedAt) < personalContactsTTL {
		return p.contacts
	}
	got, err := p.load(ctx)
	if err != nil {
		slog.Warn("personal notify: контакты не прочитаны", "err", err)
		return p.contacts
	}
	if got == nil {
		got = map[string]string{}
	}
	p.contacts, p.loadedAt = got, time.Now()
	return got
}

// validEmail — один адрес без имени и угловых скобок: из таблицы он уходит в
// RCPT и заголовок To.
func validEmail(s string) bool {
	if s == "" || len(s) > 254 || strings.ContainsAny(s, "\r\n,<> ") {
		return false
	}
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && a.Name == ""
}

// personalTransition — изменение оператора (workflow): письма прежнему и
// новому ответственному, если изменил не он сам.
func (e *engine) personalTransition(prev *incidents.Incident, in workflowRequest, status, owner string) {
	if e.personal == nil || prev == nil {
		return
	}
	old := prev.Owner
	base := notify.PersonalChange{IncidentID: prev.IncidentID, Title: prev.RuleTitle, Status: status, By: in.Actor, Urgent: true}
	if old != "" && old != in.Actor && old != owner {
		c := base
		if owner == "" {
			c.What = i18n.T("вы сняты с инцидента")
		} else {
			c.What = i18n.T("инцидент передан ") + owner
		}
		e.personal.digest.Add(old, c)
	}
	if owner != "" && owner != in.Actor && owner != old {
		c := base
		c.What = i18n.T("вам назначен инцидент")
		e.personal.digest.Add(owner, c)
	}
	if owner != "" && owner == old && owner != in.Actor && status != prev.Status {
		c := base
		c.What = i18n.T("статус изменён")
		e.personal.digest.Add(owner, c)
	}
}

// personalEngine — изменение от движка по инциденту с ответственным.
func (e *engine) personalEngine(inc *incidents.Incident, what string) {
	if e.personal == nil || inc == nil || inc.Owner == "" {
		return
	}
	e.personal.digest.Add(inc.Owner, notify.PersonalChange{
		IncidentID: inc.IncidentID, Title: inc.RuleTitle, Status: inc.Status,
		What: what, By: engineActor, Events: inc.EventCount,
	})
}

// flushPersonal — письма по истёкшим окнам; отправка — вне главного цикла,
// одна попытка за раз. Пока адреса ни разу не прочитаны, ящики не трогаются.
// Недоставленное (лимит, ошибка SMTP) возвращается в ящик и уйдёт позже.
func (e *engine) flushPersonal(ctx context.Context) {
	p := e.personal
	if p == nil || !p.sending.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer p.sending.Store(false)
		e.deliverPersonal(context.WithoutCancel(ctx))
	}()
}

func (e *engine) deliverPersonal(ctx context.Context) {
	p := e.personal
	contacts := p.emails(ctx)
	if contacts == nil {
		return // адреса не загружены: не флашим, чтобы не потерять изменения
	}
	msgs := p.digest.Flush(p.console)
	for i, m := range msgs {
		addr := contacts[m.Recipient]
		if !validEmail(addr) {
			// Нет адреса в профиле — сотрудник личные письма не получает.
			slog.Debug("personal notify: нет адреса", "user", m.Recipient)
			continue
		}
		err := p.mail.SendTo(ctx, []string{addr}, m.Subject, m.Body)
		if err == nil {
			continue
		}
		if errors.Is(err, notify.ErrRateLimited) {
			// Лимит исчерпан: остальные письма не пробуем, все — на следующую попытку.
			for _, rest := range msgs[i:] {
				p.digest.Restore(rest)
			}
			e.m.notifySuppressed.Add(1)
			slog.Warn("personal notify: лимит писем, повтор позже", "deferred", len(msgs)-i)
			return
		}
		p.digest.Restore(m)
		slog.Warn("personal notify: повтор позже", "user", m.Recipient, "err", err)
	}
}
