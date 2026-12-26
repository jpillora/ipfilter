// Package ipasn provides fast IP to ASN lookup using binary data
// generated from MaxMind GeoLite2-ASN.
//
// Default builds embed raw binary data. Build with -tags ipasn_gzip to embed
// gzipped data and decompress at init time, or with -tags ipfilter_noembed to
// load data at runtime via ipfilter.LoadData.
package ipasn

import (
	"encoding/binary"
	"net"
	"net/netip"
	"unsafe"

	"github.com/jpillora/ipfilter/internal/ipdata"
)

// ASN represents an autonomous-system record.
type ASN struct {
	Number uint32 // e.g. 13335
	Org    string // e.g. "Cloudflare, Inc."
}

var embedded ipdata.ASN

// Lookup returns the ASN for the given net.IP. Zero value if not found.
func Lookup(ip net.IP) ASN {
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if addr, ok := netip.AddrFromSlice(ip); ok {
		return IPLookup(addr)
	}
	return ASN{}
}

// IPLookup returns the ASN for the given netip.Addr. Zero value if not found.
func IPLookup(ip netip.Addr) ASN {
	if !ip.IsValid() {
		return ASN{}
	}
	ip = ip.Unmap()
	data := &embedded
	if loaded := ipdata.Current(); loaded != nil {
		data = &loaded.ASN
	}
	if ip.Is4() {
		return ipv4Lookup(ip, data)
	}
	return ipv6Lookup(ip, data)
}

func ipv4Lookup(ip netip.Addr, data *ipdata.ASN) ASN {
	ipv4Bin, ipv4Idx := data.IPv4Ranges, data.IPv4Indices
	if len(ipv4Bin) == 0 {
		return ASN{}
	}

	b := ip.As4()
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])

	i, j := 0, len(ipv4Bin)/4
	for i < j {
		h := (i + j) >> 1
		end := binary.LittleEndian.Uint32(ipv4Bin[h*4:])
		if end < n {
			i = h + 1
		} else {
			j = h
		}
	}

	if i >= len(ipv4Idx)/4 {
		return ASN{}
	}
	asnIdx := binary.LittleEndian.Uint32(ipv4Idx[i*4:])
	return readASN(data, asnIdx)
}

func ipv6Lookup(ip netip.Addr, data *ipdata.ASN) ASN {
	ipv6Bin, ipv6Idx := data.IPv6Ranges, data.IPv6Indices
	if len(ipv6Bin) == 0 {
		return ASN{}
	}

	b := ip.As16()
	high := uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
		uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
	low := uint64(b[8])<<56 | uint64(b[9])<<48 | uint64(b[10])<<40 | uint64(b[11])<<32 |
		uint64(b[12])<<24 | uint64(b[13])<<16 | uint64(b[14])<<8 | uint64(b[15])

	i, j := 0, len(ipv6Bin)/16
	for i < j {
		h := (i + j) >> 1
		endHigh := binary.LittleEndian.Uint64(ipv6Bin[h*16:])
		endLow := binary.LittleEndian.Uint64(ipv6Bin[h*16+8:])
		if endHigh < high || (endHigh == high && endLow < low) {
			i = h + 1
		} else {
			j = h
		}
	}

	if i >= len(ipv6Idx)/4 {
		return ASN{}
	}
	asnIdx := binary.LittleEndian.Uint32(ipv6Idx[i*4:])
	return readASN(data, asnIdx)
}

// readASN reads ASN record at index from asn.bin and returns ASN with org
// constructed as a zero-copy string view into orgs.txt.
func readASN(data *ipdata.ASN, idx uint32) ASN {
	asnBin, orgsTxt := data.Records, data.Organizations
	base64 := int64(idx) * 12
	if base64+12 > int64(len(asnBin)) {
		return ASN{}
	}
	base := int(base64)
	num := binary.LittleEndian.Uint32(asnBin[base:])
	off := binary.LittleEndian.Uint32(asnBin[base+4:])
	ln := binary.LittleEndian.Uint16(asnBin[base+8:])

	var org string
	orgEnd := uint64(off) + uint64(ln)
	if ln > 0 && orgEnd <= uint64(len(orgsTxt)) {
		org = unsafe.String(&orgsTxt[int(off)], int(ln))
	}
	return ASN{Number: num, Org: org}
}
