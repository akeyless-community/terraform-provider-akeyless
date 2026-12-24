package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
)

// removeFields handles fields that are gone from the SDK. They stay in the schema as deprecated, so
// existing configs keep working, and are no longer sent.
func (g *generator) removeFields(removed []removedField) error {
	byFile := map[string][]removedField{}
	for _, r := range removed {
		byFile[r.File] = append(byFile[r.File], r)
	}
	names := make([]string, 0, len(byFile))
	for name := range byFile {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(g.dir, name)
		s, err := parseSource(path, name)
		if err != nil {
			return err
		}
		done := map[string]bool{}
		for _, r := range byFile[name] {
			key, edits, reason := s.dropField(r, g.before[r.Struct][r.GoName].Name)
			if reason != "" {
				g.stops = append(g.stops, stop{name, r.Struct + "." + r.GoName, reason})
				continue
			}
			s.edits = append(s.edits, edits...)
			if !done[key] {
				done[key] = true
				s.edits = append(s.edits, s.deprecate(key)...)
				g.deprecated = append(g.deprecated, name+": "+key)
			}
		}
		if err := s.save(path); err != nil {
			return err
		}
	}
	return nil
}

// dropField removes the statement that sets a field on a request, and the variable it used when
// nothing else uses it.
func (s *source) dropField(r removedField, jsonName string) (string, []edit, string) {
	key := strings.ReplaceAll(jsonName, "-", "_")
	if entry := s.schemaEntry(key); entry == nil {
		return "", nil, "gone from the SDK, and " + key + " is not in the schema"
	}
	for _, fn := range s.funcs {
		uses := false
		for _, req := range requestsIn(fn, s.alias, nil) {
			uses = uses || req.Struct == r.Struct
		}
		if !uses {
			continue
		}
		var target ast.Stmt
		count := 0
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			block, ok := n.(*ast.BlockStmt)
			if !ok {
				return true
			}
			for _, st := range block.List {
				inner := st
				// an if that only sets this field goes away as a whole
				if cond, ok := st.(*ast.IfStmt); ok && cond.Else == nil && cond.Init == nil && len(cond.Body.List) == 1 {
					inner = cond.Body.List[0]
				}
				if sets(inner, r.GoName) && (target == nil || target.Pos() > st.Pos() || target.End() < st.End()) {
					target = st
					count++
				}
			}
			return true
		})
		if count != 1 {
			return "", nil, "gone from the SDK, and it is set in more than one statement"
		}
		edits := []edit{s.cut(target)}
		used := map[string]bool{}
		ast.Inspect(target, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				used[id.Name] = true
			}
			return true
		})
		for _, st := range fn.Body.List {
			as, ok := st.(*ast.AssignStmt)
			if !ok || as.Tok != token.DEFINE || len(as.Lhs) != 1 {
				continue
			}
			id, ok := as.Lhs[0].(*ast.Ident)
			if ok && used[id.Name] && countIdent(fn.Body, id.Name)-countIdent(target, id.Name) == 1 {
				edits = append(edits, s.cut(st))
			}
		}
		return key, edits, ""
	}
	return "", nil, "gone from the SDK, and the script cannot find where it is set"
}

// sets tells whether a statement only sets one field: a call with &x.Field, or x.Field = v.
func sets(st ast.Stmt, field string) bool {
	switch t := st.(type) {
	case *ast.ExprStmt:
		return hasField(t, field)
	case *ast.AssignStmt:
		return t.Tok == token.ASSIGN && hasField(t.Lhs[0], field)
	}
	return false
}

func hasField(n ast.Node, field string) bool {
	found := false
	ast.Inspect(n, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == field {
			found = true
		}
		return true
	})
	return found
}

func countIdent(n ast.Node, name string) int {
	count := 0
	ast.Inspect(n, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			count++
		}
		return true
	})
	return count
}

// cut removes a statement with its line break.
func (s *source) cut(st ast.Stmt) edit {
	end := s.at(st.End())
	if end < len(s.text) && s.text[end] == '\n' {
		end++
	}
	return edit{s.at(st.Pos()), end, ""}
}

func (s *source) schemaEntry(key string) *ast.CompositeLit {
	if s.res == nil {
		return nil
	}
	fields, ok := value(s.res, "Schema").(*ast.CompositeLit)
	if !ok {
		return nil
	}
	for _, e := range fields.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if b, ok := kv.Key.(*ast.BasicLit); ok && b.Value == fmt.Sprintf("%q", key) {
				lit, _ := kv.Value.(*ast.CompositeLit)
				return lit
			}
		}
	}
	return nil
}

func (s *source) deprecate(key string) []edit {
	entry := s.schemaEntry(key)
	if value(entry, "Deprecated") != nil {
		return nil
	}
	end := s.at(entry.Rbrace)
	return []edit{{end, end, "Deprecated: \"No longer supported by Akeyless and has no effect\",\n"}}
}
