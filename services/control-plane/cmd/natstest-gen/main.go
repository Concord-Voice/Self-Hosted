// Command natstest-gen writes private, disposable NATS test credentials.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/nats/natstest"
)

func main() {
	output := flag.String("output", "", "absolute output directory")
	flag.Parse()
	if *output == "" || !filepath.IsAbs(*output) {
		fmt.Fprintln(os.Stderr, "natstest-gen: --output must be an absolute directory")
		os.Exit(2)
	}
	if _, err := natstest.Generate(*output); err != nil {
		fmt.Fprintln(os.Stderr, "natstest-gen: generation failed")
		os.Exit(1)
	}
}
