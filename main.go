//go:build !windows

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
)

type addressRanges []string

func (r *addressRanges) String() string {
	return strings.Join(*r, ", ")
}

func (r *addressRanges) Set(value string) error {
	*r = append(*r, value)
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var ranges addressRanges
	var cfg settings
	var target device
	flags := flag.NewFlagSet("FindUbuntu", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Var(&ranges, "range", "Authorized IPv4 CIDR, single IP, or start-end range (repeatable)")
	flags.StringVar(&target.Fingerprint, "fingerprint", "", "Trusted SSH host key fingerprint (SHA256:...)")
	flags.StringVar(&target.KeyType, "key", "ED25519", "SSH key type (ED25519, RSA, P-256, P-384, P-521)")
	flags.StringVar(&target.LastIP, "last-ip", "", "Previously verified IPv4 address to check first if in range")
	flags.IntVar(&cfg.Port, "port", 22, "SSH port (1-65535)")
	flags.IntVar(&cfg.Workers, "workers", 16, "Concurrent connections (1-64)")
	flags.IntVar(&cfg.TimeoutMS, "timeout-ms", 3000, "Timeout per address in milliseconds (100-60000)")
	findAll := flags.Bool("all", false, "Continue scanning after the first match")
	verbose := flags.Bool("verbose", false, "Print each probe outcome to stderr")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	target.KeyType = strings.ToUpper(strings.TrimSpace(target.KeyType))
	target.Fingerprint = strings.TrimSpace(target.Fingerprint)
	target.LastIP = strings.TrimSpace(target.LastIP)
	switch {
	case flags.NArg() != 0:
		fmt.Fprintln(stderr, "Unexpected positional arguments. Use -help for usage.")
		return 2
	case !validFingerprint(target.Fingerprint):
		fmt.Fprintln(stderr, "Provide a complete trusted SHA256 fingerprint using -fingerprint.")
		return 2
	case len(keyAlgorithms[target.KeyType]) == 0:
		fmt.Fprintln(stderr, "Unsupported SSH key type. Use -help for supported types.")
		return 2
	case cfg.Port < 1 || cfg.Port > 65535 || cfg.Workers < 1 || cfg.Workers > 64 ||
		cfg.TimeoutMS < 100 || cfg.TimeoutMS > 60000:
		fmt.Fprintln(stderr, "Port, worker count or timeout is outside the supported range. See -help.")
		return 2
	}
	if target.LastIP != "" {
		if _, err := ipv4Number(target.LastIP); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	}
	addresses, err := parseAddresses(strings.Join(ranges, "\n"))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	cfg.PreferLastIP = target.LastIP != ""
	cfg.StopOnMatch = !*findAll
	output := make(chan probeResult, cfg.Workers)
	go scan(ctx, addresses, cfg, target, output)
	var completed, responses, matches int
	for result := range output {
		completed++
		if result.Fingerprint != "" {
			responses++
		}
		if *verbose {
			fmt.Fprintf(stderr, "%s\t%s\n", result.IP, result.Status)
		}
		if result.Status == "匹配" && (*findAll || matches == 0) {
			fmt.Fprintln(stdout, result.IP)
			matches++
		}
	}
	if ctx.Err() != nil {
		fmt.Fprintf(stderr, "Cancelled (%d/%d addresses checked).\n", completed, len(addresses))
		return 130
	}
	if matches == 0 {
		fmt.Fprintf(stderr, "No matching IP (%d addresses checked, %d SSH host keys received).\n", completed, responses)
		return 1
	}
	return 0
}
