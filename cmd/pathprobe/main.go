// Command pathprobe measures what a network path does to traffic, and says so
// in a form a monitoring system can act on.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/vladimirkamayev88/pathprobe/internal/version"
)

// exitUsage is deliberately outside the 0-4 range the severity scale owns, so
// a mistyped flag can never be mistaken for a verdict about a path.
const exitUsage = 64

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(exitUsage)
	}

	var (
		code int
		err  error
	)
	switch os.Args[1] {
	case "run":
		code, err = cmdRun(ctx, os.Args[2:])
	case "watch":
		code, err = cmdWatch(ctx, os.Args[2:])
	case "agent":
		code, err = cmdAgent(ctx, os.Args[2:])
	case "codes":
		code, err = cmdCodes(os.Args[2:])
	case "version", "--version", "-version":
		fmt.Println(version.String())
		return
	case "help", "--help", "-h":
		usage(os.Stdout)
		return
	default:
		fmt.Fprintf(os.Stderr, "pathprobe: unknown command %q\n\n", os.Args[1])
		usage(os.Stderr)
		os.Exit(exitUsage)
	}

	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "pathprobe: interrupted")
			os.Exit(exitUsage)
		}
		fmt.Fprintf(os.Stderr, "pathprobe: %v\n", err)
		if code == 0 {
			code = exitUsage
		}
	}
	os.Exit(code)
}

func usage(w *os.File) {
	fmt.Fprintf(w, `%s

pathprobe measures how a network path treats traffic between two Linux hosts:
whether it carries full-size packets, whether it rate-limits, whether it treats
TLS handshakes differently depending on the name inside them, and whether any of
that has changed since the last time you looked.

USAGE
  pathprobe <command> [flags]

COMMANDS
  agent     run the far-end responder (start this on the remote host first)
  run       measure one target once and print a verdict
  watch     measure a set of targets on a schedule, for monitoring
  codes     list the finding codes and what each one means
  version   print build identity

EXIT CODES
  0  ok         nothing outside expectations
  1  degraded   measurably worse than it should be, still working
  2  impaired   part of the traffic profile fails
  3  blocked    the tested transport is unusable
  4  error      a check could not run: the path was not assessed
  64 usage      bad invocation

Run 'pathprobe <command> -h' for the flags of a command.
`, version.String())
}
