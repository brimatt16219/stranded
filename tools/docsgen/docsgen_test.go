package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/rules"
)

func build(t *testing.T) map[string][]byte {
	t.Helper()
	files, err := Build(t.Context(), filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// TestSite builds the real site and follows every link in it.
func TestSite(t *testing.T) {
	files := build(t)
	external, err := Check(files)
	if err != nil {
		t.Fatal(err)
	}
	if len(external) < 10 {
		t.Errorf("only %d links leave the site, but every AWS source should be one", len(external))
	}
	// Reports link to these addresses.
	for _, r := range rules.Catalog {
		if _, ok := files["rules/"+strings.ToLower(r.ID)+"/index.html"]; !ok {
			t.Errorf("rule %s has no page", r.ID)
		}
	}
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	table := string(files["kb/index.html"])
	for _, s := range k.Sources {
		if !strings.Contains(table, s.URL) {
			t.Errorf("the knowledge base page lacks the source %s", s.ID)
		}
	}
	if got := strings.Count(table, "<tr>"); got != len(k.Facts)+len(kb.Kinds) {
		t.Errorf("the knowledge base page has %d rows, want %d facts and %d headings", got, len(k.Facts), len(kb.Kinds))
	}
	for name, want := range map[string]string{
		"index.html": "SSC001", "reference/cli/index.html": "--i-understand-this-is-a-sandbox", "404.html": "https://", "rules/ssc003/index.html": "../../guides/regional-sts/",
	} {
		if !strings.Contains(string(files[name]), want) {
			t.Errorf("%s lacks %q", name, want)
		}
	}
}

func TestCheckFindsProblems(t *testing.T) {
	page := func(body string) []byte { return []byte("<h1 id=\"top\">x</h1>" + body) }
	tests := map[string]string{
		"leads nowhere":     `<a href="b/">x</a>`,
		"does not exist":    `<a href="#nope">x</a>`,
		"neither relative":  `<a href="http://example.com">x</a>`,
		"nor https":         `<a href="/root">x</a>`,
		"appears twice":     `<p id="top"></p>`,
		"has 2 main":        `<h1>y</h1>`,
		`"../../x/" leads`:  `<a href="../../x/">x</a>`,
		`"gone.css" leads`:  `<link href="gone.css">`,
		`"a/#nope" names a`: `<a href="a/#nope">x</a>`,
	}
	for want, body := range tests {
		_, err := Check(map[string][]byte{"index.html": page(body), "a/index.html": page("")})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", body, err, want)
		}
	}
	links, err := Check(map[string][]byte{"index.html": page(`<a href="a/#top">x</a><a href="https://example.com/">y</a>`), "a/index.html": page(`<a href="../">x</a><a href="#top">x</a>`)})
	if err != nil || len(links) != 1 {
		t.Errorf("links = %q, %v", links, err)
	}
}

func TestCheckExternal(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ok" {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer s.Close()
	if err := CheckExternal(t.Context(), []string{s.URL + "/ok"}); err != nil {
		t.Error(err)
	}
	if err := CheckExternal(t.Context(), []string{s.URL + "/ok", s.URL + "/gone"}); err == nil || !strings.Contains(err.Error(), "/gone") {
		t.Errorf("error = %v", err)
	}
}

func TestParse(t *testing.T) {
	p, err := parse("# Title\n\nOne line.\n\nBody.\n")
	if err != nil || p.Title != "Title" || p.Description != "One line." || p.Source != "Body." {
		t.Errorf("page = %+v, %v", p, err)
	}
	for _, bad := range []string{"", "Title\n\nx\n", "# Title\n", "# Title\n\n## Heading\n", "# Title\n\na [link](x)\n\nb"} {
		if _, err := parse(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// TestWrite makes sure that a wrong -out never deletes anything.
func TestWrite(t *testing.T) {
	files := map[string][]byte{"404.html": []byte("x"), "a/index.html": []byte("y")}
	out := filepath.Join(t.TempDir(), "site")
	for range 2 {
		if err := write(out, files); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "a", "index.html")); err != nil {
		t.Error(err)
	}
	mine := t.TempDir()
	keep := filepath.Join(mine, "keep")
	if err := os.WriteFile(keep, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := write(mine, files); err == nil {
		t.Error("a directory with other files was replaced")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Error(err)
	}
}
