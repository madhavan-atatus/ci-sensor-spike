// Command probe is the Phase 0 spike tool for the TigerGate CI runner sensor.
// See ../README.md. It is test code for the spike, not the product sensor.
//
//	probe check   load and attach every BPF program once, report what works
//	probe run     run one mode (audit | kill | deny) for the primitive tests
//	probe dns     minimal logging DNS forwarder for the DNS test
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: probe check|run|dns [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "check":
		err = runCheck(os.Args[2:])
	case "run":
		err = runProbe(os.Args[2:])
	case "dns":
		err = runDNS(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "probe:", err)
		os.Exit(1)
	}
}
