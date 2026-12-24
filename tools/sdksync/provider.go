package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const sdkImport = "github.com/akeylesslabs/akeyless-go/v5"

// request is one SDK request that a resource builds, with the fields the code sets.
type request struct {
	File   string
	Struct string
	Kind   string // create or update
	Set    map[string]bool
}

type providerCode struct {
	requests []request
	// requests that read or delete, which may need a new field too
	others []request
	// every SDK request struct used anywhere in the provider, including read and delete
	used map[string]bool
	// file -> schema keys
	schema map[string]map[string]bool
	// provider helper -> SDK struct it returns first
	returns map[string]string
	// schema key -> how the resources of the provider describe it
	known map[string][]knownField
}

// knownField is a field that a resource already has.
type knownField struct {
	file, doc string
	sensitive bool
}

// loadProvider parses the resources in dir (the akeyless folder) and the helpers they call.
func loadProvider(dir string) (*providerCode, error) {
	fset := token.NewFileSet()
	funcs := map[string][]*ast.FuncDecl{}
	files := map[string]*ast.File{}
	for _, pattern := range []string{"*.go", "common/*.go"} {
		paths, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			return nil, err
		}
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return nil, err
			}
			rel, _ := filepath.Rel(dir, path)
			files[rel] = f
			for _, decl := range f.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
					funcs[fn.Name.Name] = append(funcs[fn.Name.Name], fn)
				}
			}
		}
	}

	code := &providerCode{used: map[string]bool{}, schema: map[string]map[string]bool{}, returns: map[string]string{}, known: map[string][]knownField{}}
	for name, f := range files {
		alias := sdkAlias(f)
		if alias == "" {
			continue
		}
		code.schema[name] = schemaKeys(f)
		addKnown(code.known, name, f)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if res := fn.Type.Results; res != nil && len(res.List) > 1 {
				if t := types.ExprString(res.List[0].Type); strings.HasPrefix(t, "*"+alias+".") {
					code.returns[fn.Name.Name] = strings.TrimPrefix(t, "*"+alias+".")
				}
			}
			for _, r := range requestsIn(fn, alias, funcs) {
				code.used[r.Struct] = true
				r.File = name
				r.Kind = kindOf(r.Struct, fn.Name.Name)
				if r.Kind != "" && strings.HasPrefix(name, "resource_") {
					code.requests = append(code.requests, r)
				} else if r.Kind == "" {
					code.others = append(code.others, r)
				}
			}
		}
	}
	sort.SliceStable(code.others, func(i, j int) bool {
		a, b := code.others[i], code.others[j]
		return a.File+"\x00"+a.Struct < b.File+"\x00"+b.Struct
	})
	return code, nil
}

func sdkAlias(f *ast.File) string {
	for _, imp := range f.Imports {
		if path, _ := strconv.Unquote(imp.Path.Value); path == sdkImport {
			if imp.Name != nil {
				return imp.Name.Name
			}
			return "akeyless"
		}
	}
	return ""
}

// kindOf tells create from update by the name of the request, and by the function when the
// request name does not say.
func kindOf(request, fn string) string {
	for _, s := range []string{request, fn} {
		s = strings.ToLower(s)
		switch {
		case strings.Contains(s, "delete"), strings.Contains(s, "read"), strings.Contains(s, "import"):
			return ""
		case strings.Contains(s, "update"):
			return "update"
		case strings.Contains(s, "create"):
			return "create"
		}
	}
	return ""
}

// requestsIn finds `x := sdk.Struct{...}` in a function and collects the fields set on x:
// in the literal, with x.Field, or inside a helper that gets &x. When x is assigned again, the
// fields after that belong to the new request.
func requestsIn(fn *ast.FuncDecl, alias string, funcs map[string][]*ast.FuncDecl) []request {
	var out []request
	var names []string
	var starts []token.Pos
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			return true
		}
		id, ok := assign.Lhs[0].(*ast.Ident)
		if !ok {
			return true
		}
		name, set := sdkLiteral(assign.Rhs[0], alias)
		if name == "" {
			return true
		}
		out = append(out, request{Struct: name, Set: set})
		names = append(names, id.Name)
		starts = append(starts, assign.Pos())
		return true
	})
	for i := range out {
		end := fn.Body.End()
		for j := i + 1; j < len(out); j++ {
			if names[j] == names[i] {
				end = starts[j]
				break
			}
		}
		collectSet(fn.Body, names[i], starts[i], end, out[i].Set, funcs, map[*ast.FuncDecl]bool{})
	}
	return out
}

func sdkLiteral(e ast.Expr, alias string) (string, map[string]bool) {
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = u.X
	}
	lit, ok := e.(*ast.CompositeLit)
	if !ok {
		return "", nil
	}
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok {
		return "", nil
	}
	if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != alias {
		return "", nil
	}
	set := map[string]bool{}
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok {
				set[key.Name] = true
			}
		}
	}
	return sel.Sel.Name, set
}

// collectSet adds the fields set on the variable between two positions of body.
func collectSet(body ast.Node, name string, start, end token.Pos, set map[string]bool, funcs map[string][]*ast.FuncDecl, seen map[*ast.FuncDecl]bool) {
	ast.Inspect(body, func(n ast.Node) bool {
		if n != nil && (n.End() <= start || n.Pos() >= end) {
			return false
		}
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && id.Name == name {
				set[strings.TrimPrefix(x.Sel.Name, "Set")] = true
			}
		case *ast.CallExpr:
			for i, arg := range x.Args {
				if u, ok := arg.(*ast.UnaryExpr); ok && u.Op == token.AND {
					arg = u.X
				}
				if id, ok := arg.(*ast.Ident); !ok || id.Name != name {
					continue
				}
				for _, fn := range funcs[calledName(x)] {
					param := paramName(fn, i)
					if param == "" || seen[fn] || fn.Body == nil {
						continue
					}
					seen[fn] = true
					collectSet(fn.Body, param, fn.Body.Pos(), fn.Body.End(), set, funcs, seen)
				}
			}
		}
		return true
	})
}

func calledName(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

func paramName(fn *ast.FuncDecl, index int) string {
	i := 0
	for _, p := range fn.Type.Params.List {
		for _, n := range p.Names {
			if i == index {
				return n.Name
			}
			i++
		}
	}
	return ""
}

// addKnown collects the description and the sensitivity of the fields in a file.
func addKnown(known map[string][]knownField, file string, f *ast.File) {
	ast.Inspect(f, func(n ast.Node) bool {
		kv, ok := n.(*ast.KeyValueExpr)
		if !ok {
			return true
		}
		name, ok := kv.Key.(*ast.BasicLit)
		lit, isLit := kv.Value.(*ast.CompositeLit)
		if !ok || !isLit || value(lit, "Type") == nil {
			return true
		}
		key, _ := strconv.Unquote(name.Value)
		field := knownField{file: file}
		if doc, ok := value(lit, "Description").(*ast.BasicLit); ok {
			field.doc, _ = strconv.Unquote(doc.Value)
		}
		if s, ok := value(lit, "Sensitive").(*ast.Ident); ok {
			field.sensitive = s.Name == "true"
		}
		known[key] = append(known[key], field)
		return true
	})
	for _, list := range known {
		sort.SliceStable(list, func(i, j int) bool { return list[i].file < list[j].file })
	}
}

// schemaKeys returns the keys of the map[string]*schema.Schema literals in a file.
func schemaKeys(f *ast.File) map[string]bool {
	keys := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		m, ok := lit.Type.(*ast.MapType)
		if !ok {
			return true
		}
		star, ok := m.Value.(*ast.StarExpr)
		if !ok {
			return true
		}
		if sel, ok := star.X.(*ast.SelectorExpr); !ok || sel.Sel.Name != "Schema" {
			return true
		}
		for _, elt := range lit.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				if b, ok := kv.Key.(*ast.BasicLit); ok {
					if key, err := strconv.Unquote(b.Value); err == nil {
						keys[key] = true
					}
				}
			}
		}
		return true
	})
	return keys
}
