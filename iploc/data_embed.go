//go:build !ipfilter_noembed

package iploc

import (
	_ "embed"

	"github.com/jpillora/ipfilter/internal/ipdata"
)

//go:embed ipv4.bin
var ipv4Bin []byte

//go:embed ipv4.txt
var ipv4Txt []byte

//go:embed ipv6.bin
var ipv6Bin []byte

//go:embed ipv6.txt
var ipv6Txt []byte

func init() {
	embedded = ipdata.Country{
		IPv4Ranges: ipv4Bin,
		IPv4Codes:  ipv4Txt,
		IPv6Ranges: ipv6Bin,
		IPv6Codes:  ipv6Txt,
	}
}
