package main

import (
	"slices"
	"testing"
)

func TestCompare(t *testing.T) {
	small := fn{cog: 3, cyc: 2, stmts: 5, at: "a.go:1"}
	giant := fn{cog: 40, cyc: 30, stmts: 90, at: "a.go:9"}
	pkg := func(sum, n int) map[string][2]int { return map[string][2]int{"p": {sum, n}} }
	for _, c := range []struct {
		name          string
		before, after tree
		want          int // breaches
	}{
		{"unchanged", tree{map[string]fn{"p|f": giant}, pkg(40, 1)}, tree{map[string]fn{"p|f": giant}, pkg(40, 1)}, 0},
		{"small grows under the limits", tree{map[string]fn{"p|f": small}, pkg(3, 1)}, tree{map[string]fn{"p|f": {cog: 19, cyc: 14, stmts: 49}}, pkg(19, 1)}, 0},
		{"giant grows on every metric", tree{map[string]fn{"p|f": giant}, pkg(40, 1)}, tree{map[string]fn{"p|f": {cog: 41, cyc: 31, stmts: 91}}, pkg(41, 1)}, 3},
		{"giant shrinks", tree{map[string]fn{"p|f": giant}, pkg(40, 1)}, tree{map[string]fn{"p|f": {cog: 30, cyc: 20, stmts: 60}}, pkg(30, 1)}, 0},
		{"new over a limit", tree{map[string]fn{}, nil}, tree{map[string]fn{"p|g": {cog: 21}}, pkg(21, 1)}, 1},
		{"package average rises by 0.5", tree{nil, pkg(100, 10)}, tree{nil, pkg(110, 10)}, 1},
		{"package average rises under the step", tree{nil, pkg(100, 10)}, tree{nil, pkg(104, 10)}, 0},
		{"small package grows to 10 and its average falls", tree{nil, pkg(69, 4)}, tree{nil, pkg(81, 10)}, 0},
		{"new package over the average", tree{nil, nil}, tree{nil, pkg(90, 10)}, 1},
		{"package of 9 is not judged", tree{nil, pkg(9, 9)}, tree{nil, pkg(180, 9)}, 0},
	} {
		got := compare(c.before, c.after)
		if len(got) != c.want {
			t.Errorf("%s: got %d breaches %q, want %d", c.name, len(got), got, c.want)
		}
		if !slices.IsSorted(got) {
			t.Errorf("%s: not sorted", c.name)
		}
	}
}
