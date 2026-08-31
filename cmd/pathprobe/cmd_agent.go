package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/vladimirkamayev88/pathprobe/internal/agent"
)

func cmdAgent(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	var (
		pf        probeFlags
		genToken  = fs.Bool("generate-token", false, "print a fresh random token on stdout and exit")
		listen    = fs.String("listen", ":8471", "address for the control channel and the UDP responder")
		tlsListen = fs.String("tls-listen", "", "address for the TLS reflector, e.g. :8472 (empty disables it)")
		maxConns  = fs.Int("max-conns", 64, "concurrent control connections to accept")
	)
	fs.StringVar(&pf.token, "token", "", "shared secret (prefer --token-file or $"+tokenEnv+")")
	fs.StringVar(&pf.tokenFile, "token-file", "", "file holding the shared secret")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `pathprobe agent -- run the far-end responder.

Start this on the host you want to measure toward. It needs no web server, no
certificate and no DNS record; it answers probes and reports what it received.

Both sides must share a secret. Without one the agent would generate traffic for
anyone who found the port, so it refuses to start without a token.

FLAGS
`)
		fs.PrintDefaults()
		fmt.Fprint(fs.Output(), `
EXAMPLE
  install -d -m 0750 /etc/pathprobe
  pathprobe agent --generate-token > /etc/pathprobe/token
  chmod 600 /etc/pathprobe/token
  pathprobe agent --token-file /etc/pathprobe/token --tls-listen :8472

FIREWALL
  The control channel and the MTU responder share one port number: open it for
  both TCP and UDP. The MTU check is the one that needs UDP; without it the
  other checks still work.
`)
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage, nil
	}

	// Generating a token is its own operation with its own exit status. Folding
	// it into "started without a token" would make the documented redirection
	// idiom return failure and break any script running under set -e.
	if *genToken {
		fresh, err := newToken()
		if err != nil {
			return exitUsage, err
		}
		fmt.Println(fresh)
		return 0, nil
	}

	token, err := pf.resolveToken()
	if err != nil {
		return exitUsage, err
	}
	if len(token) == 0 {
		return exitUsage, fmt.Errorf(strings.TrimSpace(`
no token supplied, and the agent will not answer strangers.

  pathprobe agent --generate-token > /etc/pathprobe/token
  chmod 600 /etc/pathprobe/token
  pathprobe agent --token-file /etc/pathprobe/token

Give the same file to every probe, or pass the value in $%s`), tokenEnv)
	}

	logger := log.New(os.Stderr, "", log.LstdFlags|log.LUTC)
	if err := agent.Run(ctx, agent.Config{
		Listen:    *listen,
		TLSListen: *tlsListen,
		Token:     token,
		MaxConns:  *maxConns,
		Logger:    logger,
	}); err != nil {
		return exitUsage, err
	}
	return 0, nil
}

func newToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
