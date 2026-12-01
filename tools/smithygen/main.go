// Command smithygen generates internal/opmap/operations.json from a checkout
// of https://github.com/aws/api-models-aws at the commit in pins.json.
//
// Run it from the repository root:
//
//	go run ./tools/smithygen -models <checkout>
//	go run ./tools/smithygen -models <checkout> -check
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
)

func main() {
	os.Exit(realMain())
}

// realMain is separate from main so that deferred calls finish before os.Exit.
func realMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "smithygen:", err)
		return 1
	}
	return 0
}

func run(ctx context.Context, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("smithygen", flag.ContinueOnError)
	models := flags.String("models", "", "checkout of aws/api-models-aws")
	pinsPath := flags.String("pins", "tools/smithygen/pins.json", "pinned inputs")
	out := flags.String("out", "internal/opmap/operations.json", "generated file")
	check := flags.Bool("check", false, "fail if the generated file is out of date, without writing it")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *models == "" {
		return errors.New("-models is required")
	}

	p, err := readPins(*pinsPath)
	if err != nil {
		return err
	}
	if err := verifyCheckout(ctx, *models, p.Models.Commit); err != nil {
		return err
	}
	data, err := generate(*models, p)
	if err != nil {
		return err
	}

	if *check {
		current, err := os.ReadFile(*out)
		if err != nil {
			return err
		}
		if !bytes.Equal(current, data) {
			return fmt.Errorf("%s is out of date; run smithygen without -check", *out)
		}
		_, err = fmt.Fprintf(stdout, "%s is up to date\n", *out)
		return err
	}
	if err := os.WriteFile(*out, data, 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote %s (%d bytes)\n", *out, len(data))
	return err
}
