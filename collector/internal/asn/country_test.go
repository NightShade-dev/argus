package asn

import (
	"bytes"
	"compress/gzip"
	"maps"
	"testing"
)

func TestEnrichASCountryByRange(t *testing.T) {
	// У двух диапазонов совпадают и ASN, и название, но разные страны.
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte("1.0.0.0\t1.0.0.255\t13335\t us \tORG\n" +
		"8.8.8.8\t8.8.8.8\t15169\tGB\t\n" +
		"2606:4700::\t2606:4700::ff\t13335\tNA\tORG\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	tb, err := Parse(&buf, 3)
	if err != nil {
		t.Fatal(err)
	}
	attrs := map[string]string{"country": "DE", "src_as_country": "FR", "dst_as_country": "CN"}
	Enrich(attrs, "::ffff:1.0.0.255", "2606:4700::", tb)
	want := map[string]string{
		"country": "DE",
		SrcASN:    "13335", SrcASOrg: "ORG", "src_as_country": "US",
		DstASN: "13335", DstASOrg: "ORG", "dst_as_country": "NA",
	}
	if !maps.Equal(attrs, want) {
		t.Fatalf("attrs = %v, ожидалось %v", attrs, want)
	}
	Enrich(attrs, "", "8.8.8.8", tb)
	if !maps.Equal(attrs, map[string]string{"country": "DE", DstASN: "15169", "dst_as_country": "GB"}) {
		t.Errorf("страна AS без названия организации: %v", attrs)
	}
}

func TestEnrichASCountryOnlyForKnownPublicIPs(t *testing.T) {
	tb := mustParse(t, "1.0.0.0\t1.0.0.255\t0\tUS\tNot routed\n"+
		"10.0.0.1\t10.0.0.1\t1234\tDE\tORG\n"+
		"2001:db8::1\t2001:db8::1\t1234\tGB\tORG\n")
	for _, tc := range []struct {
		src, dst string
		table    *Table
	}{
		{"10.0.0.1", "2001:db8::1", tb},
		{"1.0.0.1", "8.8.8.8", tb},
		{"8.8.8.8", "2606:4700::1", nil},
	} {
		attrs := map[string]string{"country": "DE", "src_as_country": "FR", "dst_as_country": "CN"}
		Enrich(attrs, tc.src, tc.dst, tc.table)
		if len(attrs) != 1 || attrs["country"] != "DE" {
			t.Errorf("%s → %s: %v", tc.src, tc.dst, attrs)
		}
	}
}

func TestMissingASCountryKeepsASN(t *testing.T) {
	for _, raw := range []string{"", "None", "ZZ", "xx", "EU", "AP", "A1", "--", "US1", "Я"} {
		tb := mustParse(t, "8.8.8.8\t8.8.8.8\t15169\t"+raw+"\tGOOGLE\n")
		attrs := map[string]string{"src_as_country": "FR"}
		Enrich(attrs, "8.8.8.8", "", tb)
		if len(attrs) != 2 || attrs[SrcASN] != "15169" || attrs[SrcASOrg] != "GOOGLE" {
			t.Errorf("код %q: %v", raw, attrs)
		}
	}
}

func TestEnrichASCountryRejectsZoneBeforeUnmap(t *testing.T) {
	tb := mustParse(t, "1.1.1.1\t1.1.1.1\t13335\tAU\tORG\n")
	attrs := map[string]string{SrcASN: "2", SrcASOrg: "sender", SrcASCountry: "DE"}
	Enrich(attrs, "::ffff:1.1.1.1%zone", "::ffff:1.1.1.1", tb)
	want := map[string]string{DstASN: "13335", DstASOrg: "ORG", DstASCountry: "AU"}
	if !maps.Equal(attrs, want) {
		t.Fatalf("attrs = %v, ожидалось %v", attrs, want)
	}
}
