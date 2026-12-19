package notify

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"strings"
	"testing"
	"time"
)

func TestPersonalDigestUrgentWindow(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	d := NewPersonalDigest(time.Minute, 15*time.Minute)
	d.nowFn = func() time.Time { return now }
	d.Add("anna", PersonalChange{IncidentID: "INC-1", Title: "Подбор пароля", Status: "waiting_owner", What: "вам назначен инцидент", By: "admin", Urgent: true})
	if got := d.Flush("https://argus.example"); len(got) != 0 {
		t.Fatalf("окно ещё открыто: %+v", got)
	}
	now = now.Add(time.Minute)
	got := d.Flush("https://argus.example")
	if len(got) != 1 || got[0].Recipient != "anna" {
		t.Fatalf("одно письмо anna: %+v", got)
	}
	m := got[0]
	if m.Subject != "[ARGUS] INC-1: вам назначен инцидент" {
		t.Errorf("тема: %q", m.Subject)
	}
	for _, want := range []string{"INC-1 · Подбор пароля", "вам назначен инцидент", "статус: ждёт ответственного", "изменил: admin", "https://argus.example/incidents/INC-1"} {
		if !strings.Contains(m.Body, want) {
			t.Errorf("нет %q в письме:\n%s", want, m.Body)
		}
	}
	if again := d.Flush("https://argus.example"); len(again) != 0 {
		t.Fatalf("ящик отдан один раз: %+v", again)
	}
}

func TestPersonalDigestCalmAggregatesCorrelation(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	d := NewPersonalDigest(time.Minute, 15*time.Minute)
	d.nowFn = func() time.Time { return now }
	for i := 1; i <= 20; i++ {
		d.Add("bob", PersonalChange{IncidentID: "INC-7", Title: "Скан", Status: "in_progress", What: "новые события", By: "ARGUS", Events: uint32(i)})
		now = now.Add(30 * time.Second)
		if i < 20 && len(d.Flush("")) != 0 {
			t.Fatalf("корреляция без действия человека ждёт 15 минут (шаг %d)", i)
		}
	}
	now = now.Add(5 * time.Minute)
	got := d.Flush("")
	if len(got) != 1 {
		t.Fatalf("одно письмо за окно: %+v", got)
	}
	if !strings.Contains(got[0].Body, "событий всего: 20") || strings.Count(got[0].Body, "INC-7") != 1 {
		t.Errorf("инцидент один раз, последний счётчик:\n%s", got[0].Body)
	}
	if strings.Contains(got[0].Body, "/incidents/") {
		t.Errorf("без адреса консоли ссылки нет:\n%s", got[0].Body)
	}
}

func TestPersonalDigestUrgentShortensOpenCalmBox(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	d := NewPersonalDigest(time.Minute, 15*time.Minute)
	d.nowFn = func() time.Time { return now }
	d.Add("bob", PersonalChange{IncidentID: "INC-7", What: "новые события", By: "ARGUS", Events: 3})
	now = now.Add(2 * time.Minute)
	d.Add("bob", PersonalChange{IncidentID: "INC-8", What: "вы сняты с инцидента", By: "admin", Urgent: true})
	got := d.Flush("")
	if len(got) != 1 || !strings.Contains(got[0].Subject, "по 2 инцидентам") {
		t.Fatalf("действие человека отправляет ящик сразу, обе записи вместе: %+v", got)
	}
}

func TestPersonalDigestCapsItems(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	d := NewPersonalDigest(time.Minute, time.Minute)
	d.nowFn = func() time.Time { return now }
	for i := 0; i < personalMaxItems+50; i++ {
		d.Add("anna", PersonalChange{IncidentID: fmt.Sprintf("INC-%d", i), What: "вам назначен инцидент", By: "admin", Urgent: true})
	}
	now = now.Add(time.Minute)
	got := d.Flush("")
	if len(got) != 1 {
		t.Fatalf("одно письмо: %d", len(got))
	}
	body := got[0].Body
	if n := strings.Count(body, "вам назначен инцидент"); n != personalShown {
		t.Errorf("в письме %d инцидентов, а не %d", n, personalShown)
	}
	if !strings.Contains(body, fmt.Sprintf("и ещё %d", personalMaxItems+50-personalShown)) {
		t.Errorf("остаток посчитан с учётом отброшенных:\n%s", body[len(body)-200:])
	}
	if !strings.Contains(got[0].Subject, fmt.Sprintf("по %d инцидентам", personalMaxItems+50)) {
		t.Errorf("тема: %q", got[0].Subject)
	}
}

func TestPersonalDigestIgnoresEmpty(t *testing.T) {
	d := NewPersonalDigest(0, 0)
	d.Add("", PersonalChange{IncidentID: "INC-1"})
	d.Add("anna", PersonalChange{})
	if len(d.boxes) != 0 {
		t.Fatal("без получателя или номера ничего не копится")
	}
	if d.urgent != time.Minute || d.calm != time.Minute {
		t.Fatalf("окна по умолчанию: %v %v", d.urgent, d.calm)
	}
}

func TestEmailSendToPersonal(t *testing.T) {
	srv := newSMTP(t, false)
	host, port := srv.addr()
	if NewPersonalEmail("", 25, "a@x", "", "", false, 10) != nil || NewPersonalEmail("h", 25, "", "", "", false, 10) != nil {
		t.Fatal("без хоста или отправителя личных писем нет")
	}
	e := NewPersonalEmail(host, port, "argus@example.org", "", "", false, 10)
	if err := e.SendTo(context.Background(), []string{"anna@example.org"}, "[ARGUS] INC-1: вам назначен инцидент", "тело"); err != nil {
		t.Fatal(err)
	}
	sess := <-srv.got
	joined := strings.Join(sess.cmds, "\n")
	if !strings.Contains(joined, "RCPT TO:<anna@example.org>") || !strings.Contains(sess.body, "To: anna@example.org") {
		t.Fatalf("адресат из SendTo: %q\n%s", joined, sess.body)
	}
}

func TestEmailSendToRejectsHeaderInjection(t *testing.T) {
	e := NewPersonalEmail("127.0.0.1", 1, "argus@example.org", "", "", false, 10)
	for name, c := range map[string]struct {
		to      []string
		subject string
	}{
		"пусто":            {nil, "s"},
		"перевод в адресе": {[]string{"a@x\r\nBcc: b@x"}, "s"},
		"список в адресе":  {[]string{"a@x, b@x"}, "s"},
		"пустой адрес":     {[]string{""}, "s"},
	} {
		if err := e.SendTo(context.Background(), c.to, c.subject, "b"); !errors.Is(err, ErrBadRecipient) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Многострочный title правила: тема схлопывается в одну строку и кодируется,
// письмо SOC не теряется.
func TestEmailSubjectNormalizedAndEncoded(t *testing.T) {
	srv := newSMTP(t, false)
	host, port := srv.addr()
	e := NewEmail(host, port, "argus@example.org", "", "", []string{"soc@example.org"}, false)
	if err := e.Send(context.Background(), "[ARGUS] INC-1 HIGH · Подбор\r\nBcc: x@y\n  пароля", "тело"); err != nil {
		t.Fatal(err)
	}
	sess := <-srv.got
	var subject string
	for _, line := range strings.Split(sess.body, "\n") {
		if strings.HasPrefix(line, "Subject: ") {
			subject = strings.TrimPrefix(line, "Subject: ")
		}
		if strings.HasPrefix(line, "Bcc:") {
			t.Fatalf("перевод строки в теме дописал заголовок: %q", sess.body)
		}
	}
	got, err := new(mime.WordDecoder).DecodeHeader(subject)
	if err != nil || got != "[ARGUS] INC-1 HIGH · Подбор Bcc: x@y пароля" || !strings.HasPrefix(subject, "=?utf-8?b?") {
		t.Fatalf("тема %q → %q (%v)", subject, got, err)
	}
	if headerSubject("INC-1 ok") != "INC-1 ok" {
		t.Fatal("ASCII-тема без кодирования")
	}
}

func TestPersonalDigestRestoreMergesWithNewChanges(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	d := NewPersonalDigest(time.Minute, 15*time.Minute)
	d.nowFn = func() time.Time { return now }
	d.Add("anna", PersonalChange{IncidentID: "INC-1", Title: "Скан", Status: "waiting_owner", What: "вам назначен инцидент", By: "admin", Urgent: true})
	now = now.Add(time.Minute)
	msgs := d.Flush("")
	if len(msgs) != 1 {
		t.Fatal(msgs)
	}
	// Пока письмо не доставлено, пришли новые события по тому же и другому инциденту.
	d.Add("anna", PersonalChange{IncidentID: "INC-1", Status: "in_progress", What: "новые события", By: "ARGUS", Events: 4})
	d.Add("anna", PersonalChange{IncidentID: "INC-2", What: "новые события", By: "ARGUS", Events: 2})
	d.Restore(msgs[0])
	if got := d.Flush(""); len(got) != 0 {
		t.Fatalf("повтор не раньше окна urgent: %+v", got)
	}
	now = now.Add(time.Minute)
	got := d.Flush("")
	if len(got) != 1 {
		t.Fatalf("одно письмо: %+v", got)
	}
	body := got[0].Body
	for _, want := range []string{"INC-1 · Скан", "вам назначен инцидент; новые события; событий всего: 4", "статус: в работе · изменил: admin, ARGUS", "INC-2"} {
		if !strings.Contains(body, want) {
			t.Errorf("нет %q:\n%s", want, body)
		}
	}
	// Восстановление в пустой ящик.
	d.Restore(got[0])
	if p := d.Pending(); len(p) != 1 || p[0] != "anna" {
		t.Fatalf("ящик вернулся: %v", p)
	}
	d.Restore(PersonalMessage{Recipient: "anna"}) // без содержимого — ничего
}
