package config

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestRuntimeEnvRegistryCoversProductionReaders prevents a new setting from
// existing only as an undocumented os.Getenv call. The previous registry only
// checked .env.example and compose, so variables read by optional subsystems
// silently disappeared from the settings center.
func TestRuntimeEnvRegistryCoversProductionReaders(t *testing.T) {
	root := filepath.Join("..")
	envName := regexp.MustCompile(`^(ARTEX|FOFA|POSTGRES|DOCKER)_[A-Z0-9_]+$`)
	helperName := regexp.MustCompile(`(?i)env`)
	readers := map[string][]string{}
	skipDir := map[string]bool{
		".git": true, "node_modules": true, "web": true, "dist": true,
		"vendor": true, "testdata": true, "data": true, "docs": true,
	}

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != root && (skipDir[entry.Name()] || strings.HasPrefix(entry.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			name := ""
			directOS := false
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				name = fn.Name
			case *ast.SelectorExpr:
				if pkg, ok := fn.X.(*ast.Ident); ok && pkg.Name == "os" && (fn.Sel.Name == "Getenv" || fn.Sel.Name == "LookupEnv") {
					name, directOS = fn.Sel.Name, true
				}
			}
			if name == "" || (!directOS && !helperName.MatchString(name)) {
				return true
			}
			for _, arg := range call.Args {
				lit, ok := arg.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				value, unquoteErr := strconv.Unquote(lit.Value)
				if unquoteErr == nil && envName.MatchString(value) {
					readers[value] = append(readers[value], path)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("scan production environment readers: %v", err)
	}
	if len(readers) < 100 {
		t.Fatalf("scanner found only %d named readers; check its skip rules", len(readers))
	}
	names := make([]string, 0, len(readers))
	for name := range readers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, ok := LookupEnvVar(name); !ok {
			t.Errorf("%s is read by %s but absent from the settings registry", name, readers[name][0])
		}
	}
}
