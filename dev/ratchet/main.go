// Command ratchet compares the Go functions of two trees (the merge base and the change) and fails when a change
// makes code worse past a limit. Under a limit a function is free to change; over it, it may not grow. A new function
// may not start over a limit. Metrics: cognitive complexity, cyclomatic complexity and statements per function, and
// the average cognitive complexity per package. Old giants are frozen, not failed: shrinking them is always allowed.
//
// A function is known by its directory and name (receiver included), so a move between files of one package keeps
// its history. Names that repeat in a directory (several init, build-tagged twins) take their highest values. Tests,
// testdata, generated code (ast.IsGenerated) and this tool are left out. It is its own module so the repo's go.mod stays free of requires.
//
// Usage: go run . <base dir> <head dir>
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/uudashr/gocognit"
)

// The limits. A package average is over its functions' cognitive complexity.
const (
	maxCognitive  = 20
	maxCyclomatic = 15
	maxStatements = 50
	maxPkgAverage = 8.0
	// A package average is judged only in packages of at least minPkgFuncs functions (in a small one, one edit swings
	// it), and only a rise of at least pkgAverageStep in one change fails: it catches decay, not a single new branch.
	minPkgFuncs    = 10
	pkgAverageStep = 0.5
)

type fn struct {
	cog, cyc, stmts int
	at              string
}

type tree struct {
	fns  map[string]fn     // "dir|name"
	pkgs map[string][2]int // dir: sum of cognitive, count
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: ratchet <base dir> <head dir>")
		os.Exit(2)
	}
	before, err := scan(os.Args[1])
	if err == nil && len(before.fns) == 0 {
		err = fmt.Errorf("no functions in %s", os.Args[1])
	}
	var after tree
	if err == nil {
		after, err = scan(os.Args[2])
	}
	if err == nil && len(after.fns) == 0 {
		err = fmt.Errorf("no functions in %s", os.Args[2])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ratchet:", err)
		os.Exit(2)
	}
	bad := compare(before, after)
	for _, b := range bad {
		fmt.Println(b)
	}
	if len(bad) > 0 {
		os.Exit(1)
	}
}

// compare returns one line per breach, sorted.
func compare(before, after tree) []string {
	var bad []string
	check := func(at, key, what string, was, is, limit int, known bool) {
		switch {
		case is <= limit:
		case !known:
			bad = append(bad, fmt.Sprintf("%s: %s is new at %s %d, over %d", at, key, what, is, limit))
		case is > was:
			bad = append(bad, fmt.Sprintf("%s: %s grew from %s %d to %d, over %d", at, key, what, was, is, limit))
		}
	}
	for key, a := range after.fns {
		b, known := before.fns[key]
		check(a.at, key, "cognitive", b.cog, a.cog, maxCognitive, known)
		check(a.at, key, "cyclomatic", b.cyc, a.cyc, maxCyclomatic, known)
		check(a.at, key, "statements", b.stmts, a.stmts, maxStatements, known)
	}
	for dir, a := range after.pkgs {
		is := float64(a[0]) / float64(a[1])
		if is <= maxPkgAverage || a[1] < minPkgFuncs {
			continue
		}
		b, known := before.pkgs[dir]
		if !known {
			bad = append(bad, fmt.Sprintf("%s: package reaches average cognitive %.1f, over %.1f", dir, is, maxPkgAverage))
		} else if was := float64(b[0]) / float64(b[1]); is >= was+pkgAverageStep {
			bad = append(bad, fmt.Sprintf("%s: package average cognitive grew from %.2f to %.2f, over %.1f", dir, was, is, maxPkgAverage))
		}
	}
	sort.Strings(bad)
	return bad
}

func scan(root string) (tree, error) {
	t := tree{fns: map[string]fn{}, pkgs: map[string][2]int{}}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			switch d.Name() {
			case "testdata", "node_modules", "vendor", ".git":
				return filepath.SkipDir
			}
			if rel == "dev/ratchet" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		if ast.IsGenerated(f) {
			return nil
		}
		dir := filepath.ToSlash(filepath.Dir(rel))
		for _, s := range gocognit.ComplexityStats(f, fset, nil) {
			key := dir + "|" + s.FuncName
			decl := declAt(f, fset, s.Pos.Line)
			x := fn{cog: s.Complexity, at: fmt.Sprintf("%s:%d", rel, s.Pos.Line)}
			if decl != nil && decl.Body != nil {
				x.cyc, x.stmts = measure(decl.Body)
			}
			p := t.pkgs[dir]
			t.pkgs[dir] = [2]int{p[0] + x.cog, p[1] + 1}
			if old, ok := t.fns[key]; ok {
				if old.cog > x.cog {
					x.at = old.at
				}
				x.cog, x.cyc, x.stmts = max(x.cog, old.cog), max(x.cyc, old.cyc), max(x.stmts, old.stmts)
			}
			t.fns[key] = x
		}
		return nil
	})
	return t, err
}

// declAt finds the function declared on line.
func declAt(f *ast.File, fset *token.FileSet, line int) *ast.FuncDecl {
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fset.Position(fd.Pos()).Line == line {
			return fd
		}
	}
	return nil
}

// measure returns the cyclomatic complexity (1 plus each branch point, as gocyclo counts) and the statement count of
// a body: every statement but a block, nested ones included, each case clause and each else-if counted too. That is
// this tool's own scale, a little above funlen's (Validate: 234 here, 219 for funlen). Function literals count toward
// the function that holds them. A function marked //gocognit:ignore is skipped by gocognit and so by every limit here.
func measure(body *ast.BlockStmt) (cyc, stmts int) {
	cyc = 1
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt:
			cyc++
		case *ast.CaseClause:
			if x.List != nil {
				cyc++
			}
		case *ast.CommClause:
			if x.Comm != nil {
				cyc++
			}
		case *ast.BinaryExpr:
			if x.Op == token.LAND || x.Op == token.LOR {
				cyc++
			}
		}
		if s, ok := n.(ast.Stmt); ok {
			if _, block := s.(*ast.BlockStmt); !block {
				stmts++
			}
		}
		return true
	})
	return cyc, stmts
}
