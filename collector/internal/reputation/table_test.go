package reputation

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

const age = 72 * time.Hour

func parse(t *testing.T, data string) *Table {
	t.Helper()
	tbl, err := Parse(strings.NewReader(data), now, now, age)
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}

func feed(stamp time.Time, cidrs ...string) string {
	var buf strings.Builder
	for _, p := range cidrs {
		fmt.Fprintf(&buf, "{\"cidr\":%q,\"sblid\":\"TEST\",\"rir\":\"test\"}\n", p)
	}
	return fmt.Sprintf("%s{\"type\":\"metadata\",\"timestamp\":%d,\"records\":%d,\"size\":%d}\n", buf.String(), stamp.Unix(), len(cidrs), buf.Len())
}

func TestLocalMatches(t *testing.T) {
	tbl := parse(t, "# local\n1.1.1.1 # example\n1.1.1.0/24\n1.1.1.128/25\n1.1.1.0/24\n8.8.8.8\n2606:4700::/32\n")
	if tbl.Rows() != 3 || tbl.Source() != "local" {
		t.Fatalf("bad index: %+v", tbl)
	}
	for _, test := range []struct{ ip, want string }{
		{"1.1.0.255", "not_listed"}, {"1.1.1.0", "listed"}, {"1.1.1.255", "listed"}, {"1.1.2.0", "not_listed"},
		{"::ffff:8.8.8.8", "listed"}, {"8.8.8.9", "not_listed"}, {"2606:4700::1", "listed"}, {"2606:4701::", "not_listed"},
	} {
		attrs := map[string]string{"country": "GB", "src_ip_reputation": "sender", "dst_ip_rep_source": "sender"}
		tbl.Enrich(attrs, test.ip, test.ip, now)
		for _, side := range []string{"src", "dst"} {
			if attrs[side+"_ip_reputation"] != test.want || attrs[side+"_ip_rep_source"] != "local" || attrs[side+"_ip_rep_updated"] != now.Format(time.RFC3339) || attrs["country"] != "GB" {
				t.Errorf("%s %v", test.ip, attrs)
			}
		}
	}
}
func TestUnknownIsNotClean(t *testing.T) {
	tbl := parse(t, "1.1.1.1\n")
	for _, test := range []struct {
		t  *Table
		ip string
	}{
		{nil, "1.1.1.1"}, {tbl, "10.0.0.1"}, {tbl, "203.0.113.1"}, {tbl, "::1"}, {tbl, "2606:4700::1"}, {tbl, "bad"}, {tbl, ""}, {tbl, "::ffff:1.1.1.1%zone"},
	} {
		attrs := map[string]string{}
		for _, side := range []string{"src", "dst"} {
			for _, k := range []string{"_ip_reputation", "_ip_rep_source", "_ip_rep_updated"} {
				attrs[side+k] = "listed"
			}
		}
		test.t.Enrich(attrs, test.ip, test.ip, now)
		if len(attrs) != 0 {
			t.Errorf("%s retained %v", test.ip, attrs)
		}
	}
}
func TestIndependentExpiry(t *testing.T) {
	tbl := parse(t, feed(now, "1.1.1.0/24", "1.1.1.0/24")+feed(now.Add(-age), "2606:4700::/32"))
	attrs := map[string]string{}
	tbl.Enrich(attrs, "1.1.1.1", "2606:4700::1", now)
	if tbl.Rows() != 2 || tbl.Fresh(now) || attrs["src_ip_reputation"] != "listed" || attrs["dst_ip_reputation"] != "stale" || attrs["dst_ip_rep_source"] != "drop" {
		t.Fatal(attrs)
	}
	tbl.Enrich(attrs, "1.1.1.1", "8.8.8.8", now.Add(age))
	if attrs["src_ip_reputation"] != "stale" || attrs["dst_ip_reputation"] != "stale" {
		t.Fatal(attrs)
	}
}
func TestLocalInventoryDoesNotImplyReputationCoverage(t *testing.T) {
	for _, raw := range []string{"10.0.0.0/8", "192.0.2.1", "::ffff:127.0.0.1", "fd00::/8", "1.1.1.1\n::1"} {
		if _, err := Parse(strings.NewReader(raw), now, now, age); err == nil {
			t.Errorf("non-public input accepted: %s", raw)
		}
	}
}

func TestRejectDamagedInput(t *testing.T) {
	v4, v6 := feed(now, "1.1.1.0/24"), feed(now, "2606:4700::/32")
	for i, v := range []string{"", "# empty", "1.1.1.1\nbad", "1.1.1.1/24", "0.0.0.0/0", "::/0", "::ffff:1.1.1.0/120", "8.8.8.8%bad", strings.Repeat("x", maxLine+1), v4, v6, v6 + v4, v4 + v4, v4 + v6 + v4, v4 + "{", v4 + strings.Replace(v6, "records\":1", "records\":2", 1), v4 + strings.Replace(v6, "size\":", "size\":7", 1), feed(now.Add(time.Hour), "1.1.1.1/32") + v6, "{}\n" + v6} {
		if _, err := Parse(strings.NewReader(v), now, now, age); err == nil {
			t.Errorf("%d: accepted malformed data", i)
		}
	}
}
func TestAtomicReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "list")
	put := func(value string, when time.Time) {
		if err := os.WriteFile(path+".tmp", []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path+".tmp", when, when); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			t.Fatal(err)
		}
	}
	db := &DB{path: path, maxAge: age}
	if db.Table() != nil || (*DB)(nil).Table() != nil {
		t.Fatal("unexpected database")
	}
	put("1.1.1.1", now)
	if err := db.reload(now); err != nil {
		t.Fatal(err)
	}
	old := db.Table()
	for _, row := range []struct {
		val  string
		when time.Time
	}{{"broken", now}, {"1.1.1.2", now.Add(-age)}} {
		put(row.val, row.when)
		if err := db.reload(now); err == nil || db.Table() != old {
			t.Fatalf("bad update: %v", err)
		}
	}
	put("1.1.1.2", now)
	if err := db.reload(now); err != nil || db.Table() == old {
		t.Fatalf("same mtime and size but new inode: %v", err)
	}
	v6 := feed(now, "2606:4700::/32")
	put(feed(now, "1.1.1.1/32")+v6, now)
	if err := db.reload(now); err != nil {
		t.Fatal(err)
	}
	put(feed(now.Add(-time.Hour), "1.1.1.2/32")+v6, now)
	if err := db.reload(now); err == nil {
		t.Fatal("older DROP replaced current snapshot")
	}
}
