// Command ssc finds control-plane dependencies on recovery paths.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/brimatt16219/stranded/internal/cli"
)

func main() {
	os.Exit(run())
}

// run is separate from main so that deferred calls finish before os.Exit.
func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return cli.Run(ctx, cli.NewRootCommand(), os.Args[1:], os.Stdout, os.Stderr)
}
