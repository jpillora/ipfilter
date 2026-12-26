//go:build ipfilter_noembed

package ipfilter

import (
	"io"
	"log"
	"net"
	"testing"

	"github.com/jpillora/ipfilter/internal/ipdatatest"
	"github.com/jpillora/ipfilter/ipasn"
)

func TestMain(m *testing.M) {
	for _, ip := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		if country := IPToCountry(ip); country != "" {
			log.Fatalf("before loading: IPToCountry(%q) = %q", ip, country)
		}
		if asn := ipasn.Lookup(net.ParseIP(ip)); asn != (ipasn.ASN{}) {
			log.Fatalf("before loading: ASN lookup for %q = %+v", ip, asn)
		}
	}
	r, err := ipdatatest.Open(".")
	if err != nil {
		log.Fatal(err)
	}
	err = LoadDataReader(r)
	r.Close()
	if err != nil {
		log.Fatal(err)
	}
	m.Run()
}

func TestReleaseData(t *testing.T) {
	checkReleaseLookups(t)
}

func checkReleaseLookups(t *testing.T) {
	t.Helper()
	for _, ip := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		if country := IPToCountry(ip); country != "US" {
			t.Errorf("IPToCountry(%q) = %q, want US", ip, country)
		}
		asn := ipasn.Lookup(net.ParseIP(ip))
		if asn.Number != 15169 || asn.Org == "" {
			t.Errorf("ASN lookup for %q = %+v, want AS15169 and its organization", ip, asn)
		}
	}
}

func TestLoadDataPreservesTablesOnError(t *testing.T) {
	r, err := ipdatatest.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	blob, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := LoadData(blob); err != nil {
		t.Fatal(err)
	}
	blob[len(blob)-8] ^= 1 // Corrupt the gzip checksum after all table bytes.
	if err := LoadData(blob); err == nil {
		t.Fatal("LoadData accepted a blob with a corrupt checksum")
	}
	checkReleaseLookups(t)
}
