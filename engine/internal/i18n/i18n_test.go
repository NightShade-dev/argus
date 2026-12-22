package i18n

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var (
	cyrillic = regexp.MustCompile(`[А-Яа-яЁё]`)
	verb     = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z%]`)
)

// Каждая строка i18n.T("…") движка переведена, глаголы fmt совпадают по порядку.
func TestCatalogComplete(t *testing.T) {
	seen := map[string]bool{}
	err := filepath.WalkDir("../..", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "T" {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "i18n" {
				return true
			}
			if lit, ok := call.Args[0].(*ast.BasicLit); ok {
				key, _ := strconv.Unquote(lit.Value)
				seen[key] = true
				if _, ok := catalog[key]; !ok {
					t.Errorf("%s: нет перевода: %q", p, key)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) < 200 {
		t.Fatalf("найдено всего %d строк", len(seen))
	}
	for ru, en := range catalog {
		if cyrillic.MatchString(en) {
			t.Errorf("кириллица в переводе: %q", en)
		}
		if a, b := verb.FindAllString(ru, -1), verb.FindAllString(en, -1); !slices.Equal(a, b) {
			t.Errorf("%q: глаголы %v, в переводе %v", ru, a, b)
		}
		if strings.HasPrefix(ru, " ") != strings.HasPrefix(en, " ") && !strings.HasPrefix(en, ";") && !strings.HasPrefix(en, ",") {
			t.Errorf("%q: потерян пробел в начале: %q", ru, en)
		}
		if strings.HasSuffix(ru, " ") != strings.HasSuffix(en, " ") {
			t.Errorf("%q: потерян пробел в конце: %q", ru, en)
		}
	}
}

func TestPrefixInBothLanguages(t *testing.T) {
	const ru = "Репутация IP · "
	for _, s := range []string{ru + "x", EN(ru) + "x"} {
		if rest, ok := CutPrefix(s, ru); !ok || rest != "x" {
			t.Errorf("%q: %q %v", s, rest, ok)
		}
	}
	if HasPrefix("другое", ru) {
		t.Error("чужая строка принята")
	}
}
