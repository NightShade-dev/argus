// Package reputation checks public IPs against a local, immutable snapshot.
// No queries, DNS or other network access are made in the collector.
package reputation

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/devitex-soft/argus/collector/internal/asn"
)

const (
	maxBytes   = 16 << 20
	maxEntries = 250000
	maxLine    = 4096
)

type family struct {
	prefixes  []netip.Prefix
	published int64
	updated   string
	expires   time.Time
}

// Table contains both families. No coverage for a family means "unknown".
type Table struct {
	source string
	v4, v6 family
}

func (t *Table) Source() string { return t.source }
func (t *Table) Rows() int      { return len(t.v4.prefixes) + len(t.v6.prefixes) }

func (f *family) index(stamp time.Time, maxAge time.Duration) {
	f.published = stamp.Unix()
	f.updated = stamp.UTC().Format(time.RFC3339)
	f.expires = stamp.Add(maxAge)
	ps := f.prefixes
	// Overlapping CIDRs are always nested. Put the widest first at equal starts.
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Addr() == ps[j].Addr() {
			return ps[i].Bits() < ps[j].Bits()
		}
		return ps[i].Addr().Less(ps[j].Addr())
	})
	out := ps[:0]
	for _, p := range ps {
		if len(out) == 0 || !out[len(out)-1].Contains(p.Addr()) {
			out = append(out, p)
		}
	}
	f.prefixes = out
}

// OlderDROPThan compares the two publisher timestamps independently. An
// advance for IPv4 cannot compensate for a rollback for IPv6, or vice versa.
func (t *Table) OlderDROPThan(old *Table) bool {
	return t.source == "drop" && old.source == "drop" &&
		(t.v4.published < old.v4.published || t.v6.published < old.v6.published)
}

func (f *family) status(ip netip.Addr, now time.Time) string {
	if !now.Before(f.expires) {
		return "stale"
	}
	i := sort.Search(len(f.prefixes), func(i int) bool { return ip.Less(f.prefixes[i].Addr()) })
	if i > 0 && f.prefixes[i-1].Contains(ip) {
		return "listed"
	}
	return "not_listed"
}

type record struct {
	Type    string `json:"type"`
	CIDR    string `json:"cidr"`
	Stamp   int64  `json:"timestamp"`
	Records int    `json:"records"`
	Size    int    `json:"size"`
}

func prefix(s string) (netip.Prefix, error) {
	if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() || p != p.Masked() || p.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("ожидался IP или канонический CIDR без маршрута по умолчанию")
	}
	return p, nil
}

// Parse accepts a local IP/CIDR file, or two complete DROP JSONL files
// concatenated in v4, v6 order. Validate each trailer before indexing.
// Local files use mtime, DROP uses the publisher's timestamp per family.
func Parse(r io.Reader, mtime, now time.Time, maxAge time.Duration) (*Table, error) {
	if maxAge <= 0 {
		return nil, fmt.Errorf("неверный срок действия")
	}
	t := &Table{}
	lr := &io.LimitedReader{R: r, N: maxBytes + 1}
	br := bufio.NewReaderSize(lr, maxLine)
	line, trailers, bytes, rows := 0, 0, 0, 0
	valid := func(at time.Time) bool { return at.Unix() > 0 && !at.After(now.Add(5*time.Minute)) }
	for {
		raw, err := br.ReadString('\n')
		if err != nil && err != io.EOF {
			return nil, fmt.Errorf("чтение: %w", err)
		}
		if len(raw) == 0 {
			break
		}
		line++
		if lr.N <= 0 || len(raw) > maxLine {
			return nil, fmt.Errorf("строка %d: превышен лимит размера списка", line)
		}
		s := strings.TrimSpace(raw)
		if t.source == "" {
			if s == "" {
				continue
			}
			t.source = "local"
			if strings.HasPrefix(s, "{") {
				t.source = "drop"
			}
		}
		if t.source == "local" {
			s, _, _ = strings.Cut(s, "#")
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
		} else {
			var rec record
			if trailers >= 2 || json.Unmarshal([]byte(s), &rec) != nil {
				return nil, fmt.Errorf("строка %d: повреждён JSONL", line)
			}
			if rec.Type == "metadata" {
				stamp := time.Unix(rec.Stamp, 0)
				if rec.CIDR != "" || rows == 0 || rec.Records != rows || rec.Size != bytes || !valid(stamp) {
					return nil, fmt.Errorf("строка %d: неверная сводка или дата списка", line)
				}
				f := &t.v4
				if trailers == 1 {
					f = &t.v6
				}
				f.index(stamp, maxAge)
				trailers++
				rows, bytes = 0, 0
				continue
			}
			if rec.Type != "" || !strings.Contains(rec.CIDR, "/") {
				return nil, fmt.Errorf("строка %d: ожидалась сеть", line)
			}
			rows++
			bytes += len(raw)
			s = rec.CIDR
		}
		p, e := prefix(s)
		if e != nil || t.source == "drop" && (p.Addr().Is4() != (trailers == 0)) {
			return nil, fmt.Errorf("строка %d: неверный IP, CIDR или семейство адресов", line)
		}
		// Never infer public address coverage from an operator's inventory
		// of private IPs. Private addresses belong in console profiles only.
		if t.source == "local" && !asn.Public(p.Addr()) {
			return nil, fmt.Errorf("строка %d: локальный список требует публичный IP или публичный адрес сети", line)
		}
		f := &t.v6
		if p.Addr().Is4() {
			f = &t.v4
		}
		f.prefixes = append(f.prefixes, p)
		if t.Rows() > maxEntries {
			return nil, fmt.Errorf("превышен лимит записей")
		}
	}
	if t.Rows() == 0 {
		return nil, fmt.Errorf("нет диапазонов")
	}
	if t.source == "drop" {
		if trailers != 2 {
			return nil, fmt.Errorf("ожидались полные списки DROP v4 и v6")
		}
	} else {
		if !valid(mtime) {
			return nil, fmt.Errorf("неверная дата локального файла")
		}
		t.v4.index(mtime, maxAge)
		t.v6.index(mtime, maxAge)
	}
	return t, nil
}

// Enrich always strips sender-supplied values, even if the feature is off.
// A stale snapshot never yields a positive OR negative classification.
func (t *Table) Enrich(attrs map[string]string, src, dst string, now time.Time) {
	if attrs == nil {
		return
	}
	t.enrich(attrs, src, "src_ip_reputation", "src_ip_rep_source", "src_ip_rep_updated", now)
	t.enrich(attrs, dst, "dst_ip_reputation", "dst_ip_rep_source", "dst_ip_rep_updated", now)
}

func (t *Table) enrich(attrs map[string]string, raw, status, source, updated string, now time.Time) {
	delete(attrs, status)
	delete(attrs, source)
	delete(attrs, updated)
	if t == nil || raw == "" {
		return
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil || ip.Zone() != "" || !asn.Public(ip) {
		return
	}
	ip = ip.Unmap()
	f := &t.v6
	if ip.Is4() {
		f = &t.v4
	}
	if len(f.prefixes) == 0 {
		return
	}
	attrs[status] = f.status(ip, now)
	attrs[source] = t.source
	attrs[updated] = f.updated
}
