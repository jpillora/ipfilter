// Command ipfilter-data writes a release data blob to stdout.
// Run it from the ipfilter repository root.
package main

import (
	"log"
	"os"

	"github.com/jpillora/ipfilter/internal/ipdata"
)

func main() {
	if err := ipdata.Write(os.Stdout, os.DirFS(".")); err != nil {
		log.Fatal(err)
	}
}
