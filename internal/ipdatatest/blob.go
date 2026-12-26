//go:build ipfilter_noembed

package ipdatatest

import (
	"bytes"
	"io"
	"os"

	"github.com/jpillora/ipfilter/internal/ipdata"
)

// Open uses the actual release artifact when provided by CI. Otherwise it
// generates the same blob from the repository tables for local test runs.
func Open(repo string) (io.ReadCloser, error) {
	if path := os.Getenv("IPFILTER_DATA_BLOB"); path != "" {
		return os.Open(path)
	}
	var blob bytes.Buffer
	if err := ipdata.Write(&blob, os.DirFS(repo)); err != nil {
		return nil, err
	}
	return io.NopCloser(&blob), nil
}

func Load(repo string) error {
	r, err := Open(repo)
	if err != nil {
		return err
	}
	defer r.Close()
	return ipdata.Load(r)
}
