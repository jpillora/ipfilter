package ipfilter

import (
	"bytes"
	"io"

	"github.com/jpillora/ipfilter/internal/ipdata"
)

// LoadData loads the country and ASN tables from an ipfilter release data blob.
// Default builds start with embedded tables. With the ipfilter_noembed build
// tag, call this before relying on geographic filtering or ASN lookups.
// A successful load replaces both tables for all callers, including existing
// filters. A failed load preserves the current data.
// LoadData is safe to call concurrently with lookups and other loads.
func LoadData(blob []byte) error {
	return LoadDataReader(bytes.NewReader(blob))
}

// LoadDataReader is like LoadData but reads the release blob from r through EOF.
// The caller is responsible for closing r if needed.
func LoadDataReader(r io.Reader) error {
	return ipdata.Load(r)
}
