package ipdata

import (
	"encoding/binary"
	"math"
	"slices"
	"testing"
)

func TestRangeEnds(t *testing.T) {
	ipv4 := binary.LittleEndian.AppendUint32(nil, 100)
	ipv4 = binary.LittleEndian.AppendUint32(ipv4, math.MaxUint32)
	var ipv6 []byte
	for _, word := range []uint64{1, math.MaxUint64, 2, 0, math.MaxUint64, math.MaxUint64} {
		ipv6 = binary.LittleEndian.AppendUint64(ipv6, word)
	}

	for _, tc := range []struct {
		name   string
		ranges []byte
		width  int
		valid  bool
	}{
		{"IPv4 ordered", ipv4, 4, true},
		{"IPv4 descending", append(slices.Clone(ipv4[4:]), ipv4...), 4, false},
		{"IPv4 incomplete", ipv4[:4], 4, false},
		{"IPv6 ordered", ipv6, 16, true},
		{"IPv6 duplicate", append(slices.Clone(ipv6[:16]), ipv6...), 16, false},
		{"IPv6 incomplete", ipv6[:32], 16, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validRangeEnds(tc.ranges, tc.width); got != tc.valid {
				t.Fatalf("validRangeEnds = %t, want %t", got, tc.valid)
			}
		})
	}
}
