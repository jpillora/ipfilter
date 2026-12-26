// Package ipdata manages the country and ASN data shared by iploc and ipasn.
package ipdata

import (
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"math"
	"sync/atomic"
)

type Country struct {
	IPv4Ranges []byte // sorted range ends (uint32 LE)
	IPv4Codes  []byte // two bytes per range
	IPv6Ranges []byte // sorted range ends (pairs of uint64 LE)
	IPv6Codes  []byte // two bytes per range
}

type ASN struct {
	IPv4Ranges    []byte // sorted range ends (uint32 LE)
	IPv4Indices   []byte // ASN record indices (uint32 LE)
	IPv6Ranges    []byte // sorted range ends (pairs of uint64 LE)
	IPv6Indices   []byte // ASN record indices (uint32 LE)
	Records       []byte // 12 bytes per record
	Organizations []byte // concatenated organization names
}

type Tables struct {
	Country Country
	ASN     ASN
}

var current atomic.Pointer[Tables]

// Current returns the immutable runtime tables, or nil if none have been loaded.
func Current() *Tables { return current.Load() }

// Format v1 is a gzip stream containing the magic followed by ten sections in
// the order below. Each section starts with a uint32 LE length in bytes.
const magic = "IPFILTER\x01"

// Bound allocations from corrupt lengths and decompression.
const maxDataSize = 128 << 20

var tableFiles = [...]string{
	"iploc/ipv4.bin", "iploc/ipv4.txt", "iploc/ipv6.bin", "iploc/ipv6.txt",
	"ipasn/ipv4.bin", "ipasn/ipv4.idx", "ipasn/ipv6.bin", "ipasn/ipv6.idx",
	"ipasn/asn.bin", "ipasn/orgs.txt",
}

func (t *Tables) sections() [len(tableFiles)]*[]byte {
	return [len(tableFiles)]*[]byte{
		&t.Country.IPv4Ranges, &t.Country.IPv4Codes, &t.Country.IPv6Ranges, &t.Country.IPv6Codes,
		&t.ASN.IPv4Ranges, &t.ASN.IPv4Indices, &t.ASN.IPv6Ranges, &t.ASN.IPv6Indices,
		&t.ASN.Records, &t.ASN.Organizations,
	}
}

func Load(r io.Reader) error {
	tables, err := readBlob(r)
	if err != nil {
		return fmt.Errorf("ipfilter: load data: %w", err)
	}
	current.Store(tables)
	return nil
}

func readBlob(r io.Reader) (*Tables, error) {
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer z.Close()

	var header [len(magic)]byte
	if _, err := io.ReadFull(z, header[:]); err != nil {
		return nil, err
	}
	if string(header[:]) != magic {
		return nil, fmt.Errorf("unsupported data format")
	}

	tables := new(Tables)
	remaining := uint32(maxDataSize)
	for i, section := range tables.sections() {
		var size uint32
		if err := binary.Read(z, binary.LittleEndian, &size); err != nil {
			return nil, fmt.Errorf("%s size: %w", tableFiles[i], err)
		}
		if size > remaining {
			return nil, fmt.Errorf("tables exceed %d bytes", maxDataSize)
		}
		remaining -= size
		*section = make([]byte, size)
		if _, err := io.ReadFull(z, *section); err != nil {
			return nil, fmt.Errorf("%s: %w", tableFiles[i], err)
		}
	}

	// Reading to EOF verifies the gzip footer and rejects extra table data.
	var extra [1]byte
	if _, err := io.ReadFull(z, extra[:]); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("trailing table data")
		}
		return nil, err
	}
	if err := tables.validate(); err != nil {
		return nil, err
	}
	return tables, nil
}

// Write builds a release blob from the generated tables in the repository.
func Write(w io.Writer, files fs.FS) error {
	var tables Tables
	remaining := maxDataSize
	sections := tables.sections()
	for i, section := range sections {
		data, err := fs.ReadFile(files, tableFiles[i])
		if err != nil {
			return err
		}
		if len(data) > remaining {
			return fmt.Errorf("tables exceed %d bytes", maxDataSize)
		}
		remaining -= len(data)
		*section = data
	}
	if err := tables.validate(); err != nil {
		return err
	}

	z := gzip.NewWriter(w)
	if _, err := io.WriteString(z, magic); err != nil {
		return err
	}
	for _, section := range sections {
		if err := binary.Write(z, binary.LittleEndian, uint32(len(*section))); err != nil {
			return err
		}
		if _, err := z.Write(*section); err != nil {
			return err
		}
	}
	return z.Close()
}

func (t *Tables) validate() error {
	for _, table := range []struct {
		name                 string
		ranges, values       []byte
		rangeSize, valueSize int
	}{
		{"country IPv4", t.Country.IPv4Ranges, t.Country.IPv4Codes, 4, 2},
		{"country IPv6", t.Country.IPv6Ranges, t.Country.IPv6Codes, 16, 2},
		{"ASN IPv4", t.ASN.IPv4Ranges, t.ASN.IPv4Indices, 4, 4},
		{"ASN IPv6", t.ASN.IPv6Ranges, t.ASN.IPv6Indices, 16, 4},
	} {
		if len(table.ranges) == 0 || len(table.ranges)%table.rangeSize != 0 ||
			len(table.values) != len(table.ranges)/table.rangeSize*table.valueSize {
			return fmt.Errorf("invalid %s table lengths", table.name)
		}
		if !validRangeEnds(table.ranges, table.rangeSize) {
			return fmt.Errorf("invalid %s range boundaries", table.name)
		}
	}
	for _, codes := range [][]byte{t.Country.IPv4Codes, t.Country.IPv6Codes} {
		for _, c := range codes {
			if c < 'A' || c > 'Z' {
				return fmt.Errorf("invalid country code")
			}
		}
	}

	records := t.ASN.Records
	if len(records) == 0 || len(records)%12 != 0 {
		return fmt.Errorf("invalid ASN records length")
	}
	for _, indices := range [][]byte{t.ASN.IPv4Indices, t.ASN.IPv6Indices} {
		for i := 0; i < len(indices); i += 4 {
			if binary.LittleEndian.Uint32(indices[i:]) >= uint32(len(records)/12) {
				return fmt.Errorf("ASN index out of range")
			}
		}
	}
	for i := 0; i < len(records); i += 12 {
		offset := binary.LittleEndian.Uint32(records[i+4:])
		length := binary.LittleEndian.Uint16(records[i+8:])
		if uint64(offset)+uint64(length) > uint64(len(t.ASN.Organizations)) {
			return fmt.Errorf("ASN organization out of range")
		}
	}
	return nil
}

// Range ends must increase strictly and include the last address in the family.
func validRangeEnds(ranges []byte, width int) bool {
	if width == 4 {
		prev := binary.LittleEndian.Uint32(ranges)
		for i := 4; i < len(ranges); i += 4 {
			end := binary.LittleEndian.Uint32(ranges[i:])
			if end <= prev {
				return false
			}
			prev = end
		}
		return prev == math.MaxUint32
	}

	prevHigh := binary.LittleEndian.Uint64(ranges)
	prevLow := binary.LittleEndian.Uint64(ranges[8:])
	for i := 16; i < len(ranges); i += 16 {
		high := binary.LittleEndian.Uint64(ranges[i:])
		low := binary.LittleEndian.Uint64(ranges[i+8:])
		if high < prevHigh || (high == prevHigh && low <= prevLow) {
			return false
		}
		prevHigh, prevLow = high, low
	}
	return prevHigh == math.MaxUint64 && prevLow == math.MaxUint64
}
