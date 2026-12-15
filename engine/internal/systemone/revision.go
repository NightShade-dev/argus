package systemone

import (
	"regexp"
	"strings"
)

// backendNames — имена бэкендов, которые приходят в model вместо ревизии:
// upstream laya-serve (laya/agent.py, Agent.predict_batch) отвечает
// «laya-rl-agent» для любого чекпойнта, и смена модели за ним невидима.
// laya-serve для ARGUS должен отдавать в model версию или хеш чекпойнта.
var backendNames = map[string]bool{"laya-rl-agent": true}

// revisionRe — белый формат ревизии: только ASCII без пробелов. Невидимые
// символы (U+200B, BOM), омоглифы (кириллическая «а»), полноширинные буквы и
// внутренние пробелы в него не входят — сравнивать с backendNames после
// нормализации не нужно: такая строка отклоняется целиком.
var revisionRe = regexp.MustCompile(`^[A-Za-z0-9._:@+/-]{1,128}$`)

// ReportedRevision — модель сообщила ревизию (после strings.TrimSpace, он
// снимает и Unicode-пробелы): строка белого формата и не имя бэкенда.
func ReportedRevision(rev string) bool {
	return revisionRe.MatchString(rev) && !backendNames[strings.ToLower(rev)]
}
