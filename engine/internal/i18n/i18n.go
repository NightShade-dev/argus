// Package i18n — язык текстов, которые движок показывает человеку: пояснения
// инцидентов, журнал реагирования, письма, ответы API. Язык один на установку
// (ARGUS_LANG=en|ru), ключ перевода — сама русская строка, каталог — en.json.
// Служебный журнал процесса (slog) и CLI не переводятся.
package i18n

import (
	_ "embed"
	"encoding/json"
	"os"
	"strings"
)

//go:embed en.json
var catalogJSON []byte

var (
	catalog = load()
	english = strings.EqualFold(strings.TrimSpace(os.Getenv("ARGUS_LANG")), "en")
)

func load() map[string]string {
	m := map[string]string{}
	if err := json.Unmarshal(catalogJSON, &m); err != nil {
		panic("i18n: en.json: " + err.Error())
	}
	return m
}

// English — тексты пишутся по-английски.
func English() bool { return english }

// T — строка (или формат fmt) на языке установки; без перевода остаётся русской.
func T(ru string) string {
	if english {
		return EN(ru)
	}
	return ru
}

// EN — английский вариант независимо от языка установки. Нужен там, где движок
// читает собственные строки из базы: они остаются на языке, на котором записаны.
func EN(ru string) string {
	if en, ok := catalog[ru]; ok {
		return en
	}
	return ru
}

// CutPrefix снимает префикс ru на любом из двух языков.
func CutPrefix(s, ru string) (string, bool) {
	if rest, ok := strings.CutPrefix(s, ru); ok {
		return rest, true
	}
	return strings.CutPrefix(s, EN(ru))
}

// HasPrefix — строка начинается с ru на любом из двух языков.
func HasPrefix(s, ru string) bool {
	_, ok := CutPrefix(s, ru)
	return ok
}
