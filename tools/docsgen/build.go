package main

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"

	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/report"
	"github.com/brimatt16219/stranded/internal/rules"
)

//go:embed theme
var theme embed.FS

// Page is one page of the site.
type Page struct {
	// Path is the address below the root, such as "rules/ssc001/". The home
	// page has an empty path.
	Path        string
	Title       string
	Description string
	// Source is the Markdown text.
	Source string
	// Edit is the file to change, from the root of the repository.
	Edit string
}

// Section is a part of the navigation.
type Section struct {
	Title string
	Pages []*Page
}

// sections lists the pages of the site in reading order. Paths that end in
// "*" stand for generated pages.
var sections = []struct {
	title string
	paths []string
}{
	{"Getting started", []string{"getting-started/"}},
	{"Concepts", []string{"concepts/control-and-data-planes/", "concepts/global-services/", "concepts/static-stability/", "concepts/recovery-paths/", "concepts/blackout-drills/"}},
	{"Guides", []string{"guides/dns-failover/", "guides/regional-sts/", "guides/replication/", "guides/ci/", "guides/drills/"}},
	{"Rules", []string{"rules/", "rules/*"}},
	{"Knowledge base", []string{"kb/"}},
	{"Reference", []string{"reference/cli/", "reference/configuration/", "reference/custom-rules/", "reference/reports/", "reference/action/"}},
	{"Security", []string{"security/"}},
	{"Project", []string{"project/faq/", "project/roadmap/", "project/changelog/"}},
}

// Build returns every file of the site by its path.
func Build(ctx context.Context, repo string) (map[string][]byte, error) {
	k, err := kb.Load()
	if err != nil {
		return nil, err
	}
	pages, err := handwritten(repo)
	if err != nil {
		return nil, err
	}
	changelog, err := os.ReadFile(filepath.Join(repo, "CHANGELOG.md")) //nolint:gosec // the caller names its own repository
	if err != nil {
		return nil, err
	}
	generated := append(rulePages(k), kbPage(k), cliPage(), &Page{ //nolint:contextcheck // the commands are listed, not run
		Path: "project/changelog/", Title: "Changelog", Description: "What changed in each version of ssc.", Edit: "CHANGELOG.md",
		Source: strings.TrimPrefix(strings.ReplaceAll(string(changelog), "\r\n", "\n"), "# Changelog\n"),
	})
	for _, p := range generated {
		if _, exists := pages[p.Path]; exists {
			return nil, fmt.Errorf("page %s is written by hand and generated", p.Path)
		}
		pages[p.Path] = p
	}
	nav, order, err := navigation(pages)
	if err != nil {
		return nil, err
	}

	layout, err := template.ParseFS(theme, "theme/*.html")
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for i, p := range order {
		body, err := render(p.Source)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.Path, err)
		}
		v := view{Page: p, Nav: nav, Body: body, Project: report.ProjectURL, Edit: report.ProjectURL + "/blob/main/" + p.Edit}
		if i > 0 {
			v.Prev = order[i-1]
		}
		if i < len(order)-1 {
			v.Next = order[i+1]
		}
		if files[p.Path+"index.html"], err = v.execute(layout, "page.html"); err != nil {
			return nil, err
		}
	}
	scan, err := demoScan(ctx, repo)
	if err != nil {
		return nil, err
	}
	home := view{Page: &Page{Description: "Stranded finds the steps of a failover that need a cloud control plane which can be down during the outage, and proves the fix in a blackout drill."}, Nav: nav, Project: report.ProjectURL, Scan: scan, Rules: len(rules.Catalog), Facts: len(k.Facts)}
	if files["index.html"], err = home.execute(layout, "home.html"); err != nil {
		return nil, err
	}
	missing := view{Page: &Page{Title: "Page not found", Description: "There is no page at this address."}, Nav: nav, Project: report.ProjectURL}
	if files["404.html"], err = missing.execute(layout, "missing.html"); err != nil {
		return nil, err
	}
	for _, name := range []string{"style.css", "site.js", "icon.svg"} {
		if files[name], err = theme.ReadFile("theme/" + name); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// handwritten reads the Markdown pages below docs/site.
func handwritten(repo string) (map[string]*Page, error) {
	root := filepath.Join(repo, "docs", "site")
	pages := map[string]*Page{}
	err := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if path.Ext(rel) != ".md" {
			return fmt.Errorf("docs/site/%s is not Markdown", rel)
		}
		data, err := os.ReadFile(name) //nolint:gosec // The name comes from the repository.
		if err != nil {
			return err
		}
		p, err := parse(strings.ReplaceAll(string(data), "\r\n", "\n"))
		if err != nil {
			return fmt.Errorf("docs/site/%s: %w", rel, err)
		}
		p.Path, p.Edit = strings.TrimSuffix(rel, ".md")+"/", "docs/site/"+rel
		pages[p.Path] = p
		return nil
	})
	return pages, err
}

// parse splits a page into its title, its description (the first paragraph)
// and the rest.
func parse(text string) (*Page, error) {
	title, rest, _ := strings.Cut(text, "\n")
	title, ok := strings.CutPrefix(title, "# ")
	if !ok {
		return nil, errors.New("the first line must be the title, as in \"# Title\"")
	}
	description, body, _ := strings.Cut(strings.TrimSpace(rest), "\n\n")
	if description == "" || strings.ContainsAny(description, "#`[*|\n") {
		return nil, errors.New("after the title there must be a one-line description in plain text")
	}
	return &Page{Title: title, Description: description, Source: body}, nil
}

// navigation puts the pages into sections and fails if one is missing on
// either side.
func navigation(pages map[string]*Page) (nav []Section, order []*Page, err error) {
	used := map[string]bool{}
	for _, s := range sections {
		section := Section{Title: s.title}
		for _, at := range s.paths {
			var found []*Page
			if prefix, all := strings.CutSuffix(at, "*"); all {
				for _, r := range rules.Catalog {
					if p := pages[prefix+strings.ToLower(r.ID)+"/"]; p != nil {
						found = append(found, p)
					}
				}
			} else if p := pages[at]; p != nil {
				found = append(found, p)
			}
			if len(found) == 0 {
				return nil, nil, fmt.Errorf("the navigation names %s, which does not exist", at)
			}
			for _, p := range found {
				used[p.Path] = true
			}
			section.Pages = append(section.Pages, found...)
		}
		nav = append(nav, section)
		order = append(order, section.Pages...)
	}
	for at := range pages {
		if !used[at] {
			return nil, nil, fmt.Errorf("the navigation lacks %s", at)
		}
	}
	return nav, order, nil
}

var markdown = goldmark.New(goldmark.WithExtensions(extension.Table), goldmark.WithParserOptions(parser.WithAutoHeadingID()))

// render turns Markdown into HTML. Raw HTML is not passed through. Tables and
// code can be wider than a phone, so they scroll, also with the keyboard.
func render(source string) (template.HTML, error) {
	var b bytes.Buffer
	if err := markdown.Convert([]byte(source), &b); err != nil {
		return "", err
	}
	text := strings.NewReplacer(
		"<table>", `<div class="scroll" tabindex="0" role="group" aria-label="Table"><table>`, "</table>", "</table></div>",
		"<pre>", `<pre tabindex="0">`, "<th></th>", `<td></td>`,
	).Replace(b.String())
	return template.HTML(text), nil //nolint:gosec // goldmark escapes raw HTML.
}

// view is what the templates see.
type view struct {
	Page       *Page
	Nav        []Section
	Body       template.HTML
	Prev, Next *Page
	Project    string
	Edit       string
	// Scan, Rules and Facts are for the home page.
	Scan         string
	Rules, Facts int
}

// Entry is a section as one page shows it.
type Entry struct {
	Section
	// Open is true for the section that the page is in, unless the page is
	// all of it.
	Open bool
}

// Sections returns the navigation of a page.
func (v *view) Sections() []Entry {
	out := make([]Entry, 0, len(v.Nav))
	for _, s := range v.Nav {
		out = append(out, Entry{Section: s, Open: len(s.Pages) > 1 && slices.Contains(s.Pages, v.Page)})
	}
	return out
}

var rooted = regexp.MustCompile(`(href|src)="/([^"]*)"`)

// execute fills a template. Links that start at the root become relative, so
// that the site works below any address. The page for missing addresses can
// appear anywhere, so its links are absolute.
func (v *view) execute(t *template.Template, name string) ([]byte, error) {
	var b bytes.Buffer
	if err := t.ExecuteTemplate(&b, name, v); err != nil {
		return nil, err
	}
	prefix := strings.Repeat("../", strings.Count(v.Page.Path, "/"))
	if name == "missing.html" {
		prefix = report.DocsURL
	}
	return rooted.ReplaceAllFunc(b.Bytes(), func(m []byte) []byte {
		parts := rooted.FindSubmatch(m)
		target := prefix + string(parts[2])
		if target == "" {
			target = "./"
		}
		return fmt.Appendf(nil, `%s="%s"`, parts[1], target)
	}), nil
}

// write replaces the output directory.
func write(out string, files map[string][]byte) error {
	// Only a directory that this tool made is ever deleted.
	if _, err := os.Stat(out); err == nil {
		if _, err := os.Stat(filepath.Join(out, "404.html")); err != nil {
			return fmt.Errorf("%s exists and is not an earlier site", out)
		}
		if err := os.RemoveAll(out); err != nil {
			return err
		}
	}
	for name, data := range files {
		target := filepath.Join(out, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return err
		}
	}
	return nil
}
