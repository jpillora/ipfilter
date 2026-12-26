//go:build ipfilter_noembed

package iploc

import (
	"log"
	"testing"

	"github.com/jpillora/ipfilter/internal/ipdatatest"
)

func TestMain(m *testing.M) {
	if err := ipdatatest.Load(".."); err != nil {
		log.Fatal(err)
	}
	m.Run()
}
