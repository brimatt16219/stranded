package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/html"

	"github.com/brimatt16219/stranded/internal/report"
)

// document is what the link check needs to know about a page.
type document struct {
	ids   map[string]bool
	links []string
	h1    int
}

func inspect(data []byte) (*document, error) {
	root, err := html.Parse(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	d := &document{ids: map[string]bool{}}
	for n := range root.Descendants() {
		if n.Type != html.ElementNode {
			continue
		}
		if n.Data == "h1" {
			d.h1++
		}
		for _, a := range n.Attr {
			switch a.Key {
			case "id":
				if d.ids[a.Val] {
					return nil, fmt.Errorf("the ID %q appears twice", a.Val)
				}
				d.ids[a.Val] = true
			case "href", "src":
				d.links = append(d.links, a.Val)
			}
		}
	}
	return d, nil
}

// Check follows every link inside the site, including the part after "#". It
// returns the links that leave the site.
func Check(files map[string][]byte) (external []string, err error) {
	documents := map[string]*document{}
	var problems []error
	for name, data := range files {
		if path.Ext(name) != ".html" {
			continue
		}
		d, err := inspect(data)
		if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", name, err))
			continue
		}
		if d.h1 != 1 {
			problems = append(problems, fmt.Errorf("%s has %d main headings, want 1", name, d.h1))
		}
		documents[name] = d
	}
	for name, d := range documents {
		for _, link := range d.links {
			u, err := url.Parse(link)
			if err != nil {
				problems = append(problems, fmt.Errorf("%s: %w", name, err))
				continue
			}
			var target string
			switch {
			case strings.HasPrefix(link, report.DocsURL):
				// The site itself, with its full address.
				target = strings.TrimPrefix(u.Scheme+"://"+u.Host+u.Path, report.DocsURL)
			case u.Scheme == "https":
				if !slices.Contains(external, link) {
					external = append(external, link)
				}
				continue
			case u.Scheme != "" || u.Host != "" || strings.HasPrefix(link, "/"):
				problems = append(problems, fmt.Errorf("%s: link %q is neither relative nor https", name, link))
				continue
			case u.Path == "":
				target = name
			default:
				target = path.Join(path.Dir(name), u.Path)
				if strings.HasSuffix(u.Path, "/") {
					target += "/"
				}
			}
			target = strings.TrimPrefix(target, "./")
			if target == "" || strings.HasSuffix(target, "/") {
				target += "index.html"
			}
			if _, ok := files[target]; !ok {
				problems = append(problems, fmt.Errorf("%s: link %q leads nowhere", name, link))
			} else if u.Fragment != "" && (documents[target] == nil || !documents[target].ids[u.Fragment]) {
				problems = append(problems, fmt.Errorf("%s: link %q names a part that does not exist", name, link))
			}
		}
	}
	slices.Sort(external)
	return external, errors.Join(problems...)
}

// CheckExternal requests every link that leaves the site.
func CheckExternal(ctx context.Context, links []string) error {
	client := &http.Client{Timeout: 30 * time.Second}
	var problems []error
	for _, link := range links {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, http.NoBody)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", "docsgen-link-check")
		resp, err := client.Do(req)
		if err != nil {
			problems = append(problems, err)
			continue
		}
		if err := resp.Body.Close(); err != nil {
			problems = append(problems, err)
		}
		if resp.StatusCode != http.StatusOK {
			problems = append(problems, fmt.Errorf("%s answered %s", link, resp.Status))
		}
	}
	return errors.Join(problems...)
}
