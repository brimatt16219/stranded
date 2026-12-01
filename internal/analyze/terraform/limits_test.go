package terraform

import (
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// shapes are inputs that make a recursive parser go deep or slow. Each takes
// the number of repetitions.
var shapes = map[string]func(n int) string{
	"parentheses":  func(n int) string { return "a = " + strings.Repeat("(", n) },
	"lists":        func(n int) string { return "a = " + strings.Repeat("[", n) },
	"not":          func(n int) string { return "a = " + strings.Repeat("!", n) + "b" },
	"minus":        func(n int) string { return "a = " + strings.Repeat("-", n) + "b" },
	"conditions":   func(n int) string { return "a = " + strings.Repeat("b?b:", n) + "b" },
	"sums":         func(n int) string { return "a = " + strings.Repeat("b+", n) + "b" },
	"directives":   func(n int) string { return "a = \"" + strings.Repeat("%{if b}", n) + "\"" },
	"heredoc":      func(n int) string { return "a = <<A\n" + strings.Repeat("%{if b}\n", n) + "A\n" },
	"templates":    func(n int) string { return "a = " + strings.Repeat("\"${", n) },
	"blocks":       func(n int) string { return strings.Repeat("a{\n", n) },
	"indexes":      func(n int) string { return "a = b" + strings.Repeat("[b", n) },
	"calls":        func(n int) string { return "a = " + strings.Repeat("f(", n) },
	"attributes":   func(n int) string { return "a = b" + strings.Repeat(".c", n) },
	"legacy index": func(n int) string { return "a = b" + strings.Repeat(".0", n) },
	"splats":       func(n int) string { return "a = b" + strings.Repeat("[*]", n) },
	"objects":      func(n int) string { return "a = " + strings.Repeat("{a=", n) },
	"loops":        func(n int) string { return "a = " + strings.Repeat("[for x in y : ", n) },
}

// inResource puts a hostile attribute where it is evaluated.
func inResource(text string) string {
	return "resource \"aws_s3_bucket\" \"x\" {\n" + text + "\n}\n"
}

func TestHostileHCLIsSafe(t *testing.T) {
	const limit = 30 * time.Second // generous, because CI machines are slow
	for name, shape := range shapes {
		// Far past the limits, where a parser would overflow, just below the
		// limit of operators, and just below the limits of nesting.
		unit := len(shape(1)) - len(shape(0))
		for _, n := range []int{(maxHCL - 1000) / unit, maxOperators - 1, maxDirectives, maxNesting - 10} {
			start := time.Now()
			if _, err := LoadHCL(fstest.MapFS{"main.tf": {Data: []byte(inResource(shape(n)))}}, "."); err != nil {
				t.Errorf("%s, %d times: %v", name, n, err)
			}
			if took := time.Since(start); took > limit {
				t.Errorf("%s, %d times, took %s", name, n, took)
			}
		}
	}
}

func TestHostileJSONIsSafe(t *testing.T) {
	documents := map[string]string{
		"lists":     strings.Repeat("[", maxHCL-1),
		"objects":   strings.Repeat(`{"a":`, maxHCL/6),
		"quotes":    strings.Repeat(`"`, maxHCL-1),
		"escapes":   `{"a":"` + strings.Repeat(`\`, maxHCL-10),
		"resources": `{"resource":` + strings.Repeat("[", 5000),
	}
	for name, shape := range shapes {
		inner := strings.ReplaceAll(strings.ReplaceAll(strings.TrimPrefix(shape(20000), "a = "), `"`, ""), "\n", " ")
		documents["template "+name] = `{"resource":{"aws_s3_bucket":{"x":{"bucket":"${` + inner + `}"}}}}`
	}
	for name, text := range documents {
		start := time.Now()
		if _, err := LoadHCL(fstest.MapFS{"main.tf.json": {Data: []byte(text)}}, "."); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if took := time.Since(start); took > 30*time.Second {
			t.Errorf("%s took %s", name, took)
		}
	}
}

// TestGrowingValuesAreSafe covers values that double at every step.
func TestGrowingValuesAreSafe(t *testing.T) {
	var text, list, object, encoded strings.Builder
	text.WriteString("locals {\n a0 = \"xxxxxxxx\"\n b0 = [\"x\"]\n c0 = { k = \"x\" }\n d0 = \"\\\"\"\n")
	for i := range 60 {
		fmt.Fprintf(&text, " a%d = \"${local.a%d}${local.a%d}\"\n", i+1, i, i)
		fmt.Fprintf(&list, " b%d = [local.b%d, local.b%d]\n", i+1, i, i)
		fmt.Fprintf(&object, " c%d = { p = local.c%d, q = local.c%d }\n", i+1, i, i)
		fmt.Fprintf(&encoded, " d%d = jsonencode([local.d%d, local.d%d])\n", i+1, i, i)
	}
	source := text.String() + list.String() + object.String() + encoded.String() + "}\n" +
		inResource("bucket = jsonencode([local.a60, local.b60, local.c60, local.d60])")
	start := time.Now()
	m, err := LoadHCL(fstest.MapFS{"main.tf": {Data: []byte(source)}}, ".")
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("took %s", took)
	}
	if len(m.Resources) != 1 || m.Resources[0].Name != "" {
		t.Errorf("resources = %+v", m.Resources)
	}
}

func TestModuleCallsAreLimited(t *testing.T) {
	twice := []byte("module \"a\" {\n source = \"./\"\n}\nmodule \"b\" {\n source = \"./\"\n}\n")
	start := time.Now()
	if _, err := LoadHCL(fstest.MapFS{"main.tf": {Data: twice}}, "."); err == nil {
		t.Error("a module that calls itself twice was accepted")
	}
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("took %s", took)
	}
}

func TestLimitsLeaveNormalFilesAlone(t *testing.T) {
	tests := map[string]struct{ name, text, want string }{
		"plain":              {"a.tf", "a = b ? [\"${c}\"] : d && !e", ""},
		"brackets in text":   {"a.tf", "a = \"" + strings.Repeat("(", 5000) + "\" # " + strings.Repeat("{", 5000), ""},
		"hyphens in text":    {"a.tf", "# " + strings.Repeat("-", 9000) + "\na-b-c = \"" + strings.Repeat("-", 9000) + "\"", ""},
		"many flat blocks":   {"a.tf", strings.Repeat("a {\n b = \"${c}\"\n}\n", 5000), ""},
		"json":               {"a.tf.json", `{"a":["` + strings.Repeat("{", 5000) + `-----"]}`, ""},
		"deep json":          {"a.tf.json", strings.Repeat("[", maxNesting+1), nestsTooDeeply},
		"json loop":          {"a.tf.json", `{"a":"${[for x in y : x]}"}`, "contains loops"},
		"deep json template": {"a.tf.json", `{"a":"${` + strings.Repeat("(", maxNesting+1) + `"}`, nestsTooDeeply},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := unsafe(tt.name, []byte(tt.text)); got != tt.want {
				t.Errorf("unsafe = %q, want %q", got, tt.want)
			}
		})
	}
}
