package severity

import "testing"

func TestParse(t *testing.T) {
	for _, name := range []string{"info", "warning", "error"} {
		if s, err := Parse(name); err != nil || string(s) != name {
			t.Errorf("Parse(%q) = %q, %v", name, s, err)
		}
	}
	for _, name := range []string{"", "Error", "off", "none", "critical"} {
		if s, err := Parse(name); err == nil {
			t.Errorf("Parse(%q) = %q, want an error", name, s)
		}
	}
}

func TestAtLeast(t *testing.T) {
	for i, s := range order {
		for j, limit := range order {
			if got := s.AtLeast(limit); got != (i >= j) {
				t.Errorf("%s.AtLeast(%s) = %v", s, limit, got)
			}
		}
	}
}
