package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"reflect"
	"strings"
)

// sdkField is one field of an SDK request struct.
type sdkField struct {
	GoName     string `json:"-"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Doc        string `json:"doc,omitempty"`
	Deprecated bool   `json:"-"`
}

// loadSDK reads the model structs of an akeyless-go folder: struct name -> Go field name -> field.
func loadSDK(dir string) (map[string]map[string]sdkField, error) {
	files, err := filepath.Glob(filepath.Join(dir, "model_*.go"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no SDK models in %s", dir)
	}
	out := map[string]map[string]sdkField{}
	fset := token.NewFileSet()
	for _, file := range files {
		node, err := parser.ParseFile(fset, file, nil, parser.ParseComments)
		if err != nil {
			return nil, err
		}
		ast.Inspect(node, func(n ast.Node) bool {
			spec, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			if st, ok := spec.Type.(*ast.StructType); ok {
				out[spec.Name.Name] = structFields(st)
			}
			return false
		})
	}
	return out, nil
}

func structFields(st *ast.StructType) map[string]sdkField {
	fields := map[string]sdkField{}
	for _, f := range st.Fields.List {
		if len(f.Names) != 1 || f.Tag == nil {
			continue
		}
		tag := reflect.StructTag(strings.Trim(f.Tag.Value, "`")).Get("json")
		doc := strings.Join(strings.Fields(f.Doc.Text()), " ")
		name := f.Names[0].Name
		fields[name] = sdkField{
			GoName:     name,
			Name:       strings.Split(tag, ",")[0],
			Type:       types.ExprString(f.Type),
			Doc:        doc,
			Deprecated: strings.Contains(strings.ToLower(doc), "deprecated"),
		}
	}
	return fields
}
