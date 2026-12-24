package main

import (
	"embed"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
)

//go:embed templates
var templates embed.FS

// family is a kind of item that is always created, read and deleted in the same way, such as a target.
type family struct {
	Template string   `json:"template"`
	Func     string   `json:"func"`
	Parts    []string `json:"parts"` // the structs of the reply that hold the fields; $details is the one of the type
}

// newResource is a resource that this run adds. The template has no fields besides the name and the target.
// The comparison then finds all the others missing, and they are written like new fields of any resource.
type newResource struct {
	File, Name, Func, Title, Create, Update string

	parts  []string
	fields map[string]bool
}

func (r newResource) Has(field string) bool { return r.fields[field] }

var words = regexp.MustCompile(`([a-z0-9])([A-Z])|([A-Z])([A-Z][a-z])`)

func snake(s string) string { return strings.ToLower(words.ReplaceAllString(s, "$1$3 $2$4")) }

// addResources writes a file for every new create request of a known family. The rest is returned with the reason.
func addResources(create []string, sdk map[string]map[string]sdkField, r rules, dir string) ([]newResource, []stop, error) {
	var added []newResource
	var left []stop
	for _, req := range create {
		res, reason := planResource(req, sdk, r, dir)
		if reason != "" {
			left = append(left, stop{File: req, Reason: reason})
			continue
		}
		fam := r.Families[strings.TrimSuffix(req, strings.SplitN(req, "Create", 2)[1])]
		tmpl, err := template.ParseFS(templates, "templates/"+fam.Template+".go.tmpl")
		if err != nil {
			return nil, nil, err
		}
		var b strings.Builder
		if err := tmpl.Execute(&b, res); err != nil {
			return nil, nil, err
		}
		code, err := format.Source([]byte(b.String()))
		if err != nil {
			return nil, nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, res.File), code, 0o644); err != nil {
			return nil, nil, err
		}
		if err := register(dir, fam.Template, res); err != nil {
			return nil, nil, err
		}
		added = append(added, res)
	}
	return added, left, nil
}

func planResource(req string, sdk map[string]map[string]sdkField, r rules, dir string) (newResource, string) {
	kind, name, _ := strings.Cut(req, "Create")
	fam, ok := r.Families[kind+"Create"]
	if !ok || name == "" {
		return newResource{}, "no template for this kind of item"
	}
	res := newResource{Create: req, Update: kind + "Update" + name, fields: map[string]bool{}}
	if sdk[res.Update] == nil {
		return res, "the SDK has no " + res.Update
	}
	for _, f := range sdk[req] {
		res.fields[f.Name] = true
	}
	suffix := strings.ReplaceAll(snake(name), " ", "_")
	details := ""
	for goName, f := range sdk["TargetTypeDetailsInput"] {
		if plain(f.Name) == plain(name)+"targetdetails" {
			details = goName
		}
	}
	for _, p := range fam.Parts {
		if strings.Contains(p, "$details") {
			if details == "" {
				return res, "the reply has no details of this type"
			}
			p = strings.ReplaceAll(p, "$details", details)
		}
		res.parts = append(res.parts, p)
	}
	if n := r.Names[name]; n != "" {
		suffix = n
	}
	res.Title = name
	res.Name = "akeyless_" + fam.Template + "_" + suffix
	res.File = "resource_" + fam.Template + "_" + suffix + ".go"
	res.Func = fmt.Sprintf(fam.Func, name)
	if _, err := os.Stat(filepath.Join(dir, res.File)); err == nil {
		return res, res.File + " already exists"
	}
	return res, ""
}

// register adds the resource to the provider, after the last one of its family.
func register(dir, prefix string, res newResource) error {
	path := filepath.Join(dir, "provider.go")
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(src), "\n")
	last := -1
	for i, l := range lines {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, `"akeyless_`+prefix+"_") && strings.Contains(l, ": ") && strings.HasSuffix(l, "(),") && strings.Contains(l, " resource") {
			last = i
		}
	}
	if last < 0 {
		return fmt.Errorf("provider.go has no %s resources", prefix)
	}
	lines[last] += fmt.Sprintf("\n%q: %s(),", res.Name, res.Func)
	out, err := format.Source([]byte(strings.Join(lines, "\n")))
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, 0o644)
}

// pick returns the rule of a field: of one resource, of a family such as rotated_secret, or of all resources.
func pick[T any](m map[string]T, x gap) (T, bool) {
	for _, key := range []string{x.File + ":" + x.Field, familyOf(x.File) + ":" + x.Field, x.Field} {
		if v, ok := m[key]; ok {
			return v, true
		}
	}
	var none T
	return none, false
}

func familyOf(file string) string {
	for _, f := range []string{"rotated_secret", "dynamic_secret", "auth_method", "target"} {
		if strings.HasPrefix(file, "resource_"+f+"_") {
			return f
		}
	}
	return ""
}
