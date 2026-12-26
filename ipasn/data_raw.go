//go:build !ipfilter_noembed && !ipasn_gzip

package ipasn

import (
	_ "embed"

	"github.com/jpillora/ipfilter/internal/ipdata"
)

//go:embed ipv4.bin
var rawIPv4Bin []byte

//go:embed ipv4.idx
var rawIPv4Idx []byte

//go:embed ipv6.bin
var rawIPv6Bin []byte

//go:embed ipv6.idx
var rawIPv6Idx []byte

//go:embed asn.bin
var rawASNBin []byte

//go:embed orgs.txt
var rawOrgsTxt []byte

func init() {
	embedded = ipdata.ASN{
		IPv4Ranges:    rawIPv4Bin,
		IPv4Indices:   rawIPv4Idx,
		IPv6Ranges:    rawIPv6Bin,
		IPv6Indices:   rawIPv6Idx,
		Records:       rawASNBin,
		Organizations: rawOrgsTxt,
	}
}
