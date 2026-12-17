// Command docsgen builds the documentation website. The pages in docs/site are
// Markdown. The rule pages, the knowledge base tables, the command reference
// and the scan on the home page come from the code and data of ssc itself, so
// they cannot go stale.
//
//	go run ./tools/docsgen -out docs/_site
//
// It fails if a link inside the site leads nowhere.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
)

func main() {
	repo := flag.String("repo", ".", "root of the repository")
	out := flag.String("out", "docs/_site", "directory to write the site to")
	external := flag.Bool("external", false, "also request every link that leaves the site")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, *repo, *out, *external); err != nil {
		fmt.Fprintln(os.Stderr, "docsgen:", err)
		os.Exit(1) //nolint:gocritic // Nothing is left to stop.
	}
}

func run(ctx context.Context, repo, out string, external bool) error {
	files, err := Build(ctx, repo)
	if err != nil {
		return err
	}
	links, err := Check(files)
	if err != nil {
		return err
	}
	if external {
		if err := CheckExternal(ctx, links); err != nil {
			return err
		}
	}
	if err := write(out, files); err != nil {
		return err
	}
	fmt.Printf("wrote %d files to %s\n", len(files), out)
	return nil
}
