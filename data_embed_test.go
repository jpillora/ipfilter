//go:build !ipfilter_noembed

package ipfilter

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"testing"
	"testing/fstest"

	"github.com/jpillora/ipfilter/internal/ipdata"
	"github.com/jpillora/ipfilter/ipasn"
)

func TestLoadDataReplacesEmbeddedTables(t *testing.T) {
	// Isolate the process-wide update from other tests of the embedded data.
	const child = "IPFILTER_TEST_REPLACE_EMBEDDED"
	if os.Getenv(child) != "1" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestLoadDataReplacesEmbeddedTables$")
		cmd.Env = append(os.Environ(), child+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("test in fresh process: %v\n%s", err, output)
		}
		return
	}

	const addr = "8.8.8.8"
	ip := net.ParseIP(addr)
	filter := New(Options{BlockedCountries: []string{"AQ"}})
	if country, asn := filter.IPToCountry(addr), ipasn.Lookup(ip); country != "US" || asn.Number != 15169 || filter.Blocked(addr) {
		t.Fatalf("embedded data for %s: country %q, ASN %+v, blocked %t", addr, country, asn, filter.Blocked(addr))
	}

	wantASN := ipasn.ASN{Number: 64496, Org: "Example"}
	record := make([]byte, 12)
	binary.LittleEndian.PutUint32(record, wantASN.Number)
	binary.LittleEndian.PutUint16(record[8:], uint16(len(wantASN.Org)))
	files := fstest.MapFS{
		"iploc/ipv4.bin": {Data: bytes.Repeat([]byte{0xff}, 4)},
		"iploc/ipv4.txt": {Data: []byte("AQ")},
		"iploc/ipv6.bin": {Data: bytes.Repeat([]byte{0xff}, 16)},
		"iploc/ipv6.txt": {Data: []byte("AQ")},
		"ipasn/ipv4.bin": {Data: bytes.Repeat([]byte{0xff}, 4)},
		"ipasn/ipv4.idx": {Data: make([]byte, 4)},
		"ipasn/ipv6.bin": {Data: bytes.Repeat([]byte{0xff}, 16)},
		"ipasn/ipv6.idx": {Data: make([]byte, 4)},
		"ipasn/asn.bin":  {Data: record},
		"ipasn/orgs.txt": {Data: []byte(wantASN.Org)},
	}
	var blob bytes.Buffer
	if err := ipdata.Write(&blob, files); err != nil {
		t.Fatal(err)
	}
	if err := LoadData(blob.Bytes()); err != nil {
		t.Fatal(err)
	}
	if country, asn := filter.IPToCountry(addr), ipasn.Lookup(ip); country != "AQ" || asn != wantASN || !filter.Blocked(addr) {
		t.Fatalf("loaded data for %s: country %q, ASN %+v, blocked %t", addr, country, asn, filter.Blocked(addr))
	}
}
