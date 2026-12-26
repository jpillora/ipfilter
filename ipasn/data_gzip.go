//go:build !ipfilter_noembed && ipasn_gzip

package ipasn

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"io"

	"github.com/jpillora/ipfilter/internal/ipdata"
)

//go:embed ipv4.bin.gz
var gzIPv4Bin []byte

//go:embed ipv4.idx.gz
var gzIPv4Idx []byte

//go:embed ipv6.bin.gz
var gzIPv6Bin []byte

//go:embed ipv6.idx.gz
var gzIPv6Idx []byte

//go:embed asn.bin.gz
var gzASNBin []byte

//go:embed orgs.txt.gz
var gzOrgsTxt []byte

func init() {
	embedded = ipdata.ASN{
		IPv4Ranges:    gunzip(gzIPv4Bin),
		IPv4Indices:   gunzip(gzIPv4Idx),
		IPv6Ranges:    gunzip(gzIPv6Bin),
		IPv6Indices:   gunzip(gzIPv6Idx),
		Records:       gunzip(gzASNBin),
		Organizations: gunzip(gzOrgsTxt),
	}
}

func gunzip(b []byte) []byte {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		panic("ipasn: gzip reader: " + err.Error())
	}
	out, err := io.ReadAll(r)
	if err != nil {
		panic("ipasn: gzip read: " + err.Error())
	}
	return out
}
