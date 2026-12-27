package main

import (
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var executeFunc = regexp.MustCompile(`(?m)^func \(a \*V2ApiService\) (\w+)Execute\(.*?\) \(\*?([\w\[\]{}. ]+), \*http\.Response, error\)`)

// loadResponses reads which struct every SDK call returns.
func loadResponses(dir string) (map[string]string, error) {
	src, err := os.ReadFile(filepath.Join(dir, "api_v2.go"))
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, m := range executeFunc.FindAllStringSubmatch(string(src), -1) {
		out[m[1]] = m[2]
	}
	return out, nil
}

// stop is a field the generator did not write, and why. A person decides and records it in rules.json.
type stop struct{ File, Field, Reason string }

type edit struct {
	pos, end int
	text     string
}

type generator struct {
	sdk       map[string]map[string]sdkField
	responses map[string]string
	rules     rules
	dir       string
	stops     []stop
	before    map[string]map[string]sdkField

	deprecated []string
	others     []request
	returns    map[string]string // provider helper -> SDK struct it returns first
	written    []gap
	fresh      map[string]newResource // resources that this run adds
	known      map[string][]knownField
	checks     []stop // fields of new resources that a person should look at
}

// source is one parsed resource file.
type source struct {
	name  string
	text  []byte
	fset  *token.FileSet
	file  *ast.File
	alias string
	funcs map[string]*ast.FuncDecl
	res   *ast.CompositeLit // the schema.Resource literal
	edits []edit
}

func (s *source) at(p token.Pos) int { return s.fset.Position(p).Offset }

func (g *generator) run(gaps []gap) error {
	byFile := map[string][]gap{}
	for _, x := range gaps {
		byFile[x.File] = append(byFile[x.File], x)
	}
	names := make([]string, 0, len(byFile))
	for name := range byFile {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := g.file(name, byFile[name]); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

func (g *generator) file(name string, gaps []gap) error {
	path := filepath.Join(g.dir, name)
	src, err := parseSource(path, name)
	if err != nil {
		return err
	}
	for _, x := range gaps {
		edits, reason := g.field(src, x)
		if reason != "" {
			g.stops = append(g.stops, stop{name, x.Field, reason})
			continue
		}
		src.edits = append(src.edits, edits...)
		g.written = append(g.written, x)
	}
	return src.save(path)
}

func parseSource(path, name string) (*source, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := &source{name: name, text: text, fset: token.NewFileSet(), funcs: map[string]*ast.FuncDecl{}}
	if s.file, err = parser.ParseFile(s.fset, path, text, parser.ParseComments); err != nil {
		return nil, err
	}
	s.alias = sdkAlias(s.file)
	for _, d := range s.file.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok {
			s.funcs[fn.Name.Name] = fn
		}
	}
	ast.Inspect(s.file, func(n ast.Node) bool {
		if lit, ok := n.(*ast.CompositeLit); ok && s.res == nil {
			if sel, ok := lit.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Resource" && value(lit, "Schema") != nil {
				s.res = lit
			}
		}
		return s.res == nil
	})
	return s, nil
}

func (s *source) save(path string) error {
	if len(s.edits) == 0 {
		return nil
	}
	sort.SliceStable(s.edits, func(i, j int) bool { return s.edits[i].pos < s.edits[j].pos })
	var out []byte
	last := 0
	for _, e := range s.edits {
		out = append(out, s.text[last:e.pos]...)
		out = append(out, e.text...)
		last = e.end
	}
	out = append(out, s.text[last:]...)
	formatted, err := format.Source(out)
	if err != nil {
		return err
	}
	return os.WriteFile(path, formatted, 0o644)
}

func value(lit *ast.CompositeLit, key string) ast.Expr {
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok && id.Name == key {
				return kv.Value
			}
		}
	}
	return nil
}

// kind describes how an SDK type is written in the schema, sent and read.
type kind struct {
	schema, elem string
	send         func(field, v string) string
	read         map[string]string // response type -> code around the getter
}

var ptrSend = func(goType string) func(string, string) string {
	return func(field, v string) string {
		return fmt.Sprintf("common.GetAkeylessPtr(&%s, %s.(%s))", field, v, goType)
	}
}

var nullSend = func(ptr, goType string) func(string, string) string {
	return func(field, v string) string {
		return fmt.Sprintf("%s.Set(akeyless_api.%s(%s.(%s)))", field, ptr, v, goType)
	}
}

// A number returned for a text field is not converted: its unit may differ (DNS timeouts are sent as "30s"
// and returned in nanoseconds).
var kinds = map[string]kind{
	"string": {schema: "TypeString", send: ptrSend("string"),
		read: map[string]string{"string": "%s", "bool": "strconv.FormatBool(%s)"}},
	"bool":  {schema: "TypeBool", send: ptrSend("bool"), read: map[string]string{"bool": "%s"}},
	"int64": {schema: "TypeInt", send: ptrSend("int"), read: map[string]string{"int64": "%s", "int32": "%s"}},
	"int32": {schema: "TypeInt", send: ptrSend("int"), read: map[string]string{"int64": "%s", "int32": "%s"}},
	"NullableString": {schema: "TypeString", send: nullSend("PtrString", "string"),
		read: map[string]string{"string": "%s"}},
	"NullableBool": {schema: "TypeBool", send: nullSend("PtrBool", "bool"), read: map[string]string{"bool": "%s"}},
	"[]string": {schema: "TypeSet", elem: "&schema.Schema{Type: schema.TypeString}",
		send: func(field, v string) string {
			return fmt.Sprintf("%s = common.ExpandStringList(%s.(*schema.Set).List())", field, v)
		}, read: map[string]string{"[]string": "%s"}},
	"map[string]string": {schema: "TypeMap", elem: "&schema.Schema{Type: schema.TypeString}",
		send: func(field, v string) string {
			return fmt.Sprintf("fields := common.ExpandStringMap(%s.(map[string]interface{}))\n%s = &fields", v, field)
		}, read: map[string]string{"map[string]string": "%s"}},
}

var secretWords = regexp.MustCompile(`(?i)password|secret|token|credential|private|seed|hmac|api.?key|passphrase`)
var defaultWords = regexp.MustCompile(`(?i)default`)

// field returns the edits that add one field, or the reason a person must decide.
func (g *generator) field(s *source, x gap) ([]edit, string) {
	if why, ok := pick(g.rules.Skip, x); ok {
		return nil, "skipped by rules.json: " + why
	}
	_, fresh := g.fresh[x.File]
	// nobody uses a new resource yet, so what is unclear is written in the safe way and listed to be checked
	check := func(reason string) { g.checks = append(g.checks, stop{x.File, x.Field, reason}) }
	required := !strings.HasPrefix(x.Type, "*") && kinds[x.Type].schema != "" && kinds[x.Type].elem == "" && !strings.HasPrefix(x.Type, "Nullable")
	if required && !fresh {
		return nil, "a new required field would break existing configs"
	}
	_, immutable := pick(g.rules.Immutable, x)
	if immutable {
		if !strings.HasPrefix(g.sdk[x.Update][g.goName(x.Update, x.Field)].Type, "*") && required {
			// the update request must repeat it
		} else {
			x.Update = ""
		}
	} else if fresh && x.Create != "" && x.Update == "" {
		immutable = true
	} else if x.Note != "" && !(fresh && x.Create == "") {
		return nil, x.Note
	}
	for _, r := range g.others {
		if r.File != x.File {
			continue
		}
		for name, f := range g.sdk[r.Struct] {
			if f.Name == x.Field && !r.Set[name] {
				return nil, "also needed in " + r.Struct
			}
		}
	}
	k, ok := kinds[strings.TrimPrefix(x.Type, "*")]
	if !ok {
		return nil, "type " + x.Type + " is not supported"
	}
	if g.rules.Ordered[x.Field] != "" && k.schema == "TypeSet" {
		k.schema = "TypeList"
		k.send = func(field, v string) string {
			return fmt.Sprintf("%s = common.ExpandStringList(%s.([]interface{}))", field, v)
		}
	}
	secret, decided := pick(g.rules.Secret, x)
	if !decided && secretWords.MatchString(x.Field+" "+x.Doc) {
		if !fresh {
			return nil, "may hold a secret: set it in \"secret\" in rules.json"
		}
		if same, ok := g.knownSecret(strings.ReplaceAll(x.Field, "-", "_")); ok {
			secret = same
		} else {
			secret = true
			check("marked as sensitive, because its name or description suggests a secret")
		}
	}
	if x.InSchema {
		return nil, "already in the schema but not sent"
	}
	if s.res == nil {
		return nil, "no schema.Resource with a Schema in this file"
	}
	if _, ok := pick(g.rules.ReadOnly, x); ok {
		return g.readOnly(s, x, k)
	}
	fields, ok := value(s.res, "Schema").(*ast.CompositeLit)
	if !ok || len(fields.Elts) == 0 {
		return nil, "the schema is not written in this file"
	}
	key := strings.ReplaceAll(x.Field, "-", "_")

	var edits []edit
	sites := 0
	for _, req := range []string{x.Create, x.Update} {
		if req == "" {
			continue
		}
		site, reason := s.sendSite(req, map[bool]string{true: "Create", false: "Update"}[req == x.Create])
		if reason != "" {
			return nil, reason
		}
		if req == x.Update && x.Add != "" {
			edits = append(edits, edit{site.pos, site.pos, fmt.Sprintf("if d.HasChange(%q) {\n%[2]s.%[3]s, %[2]s.%[4]s = common.ListChanges(d, %[1]q)\n}\n",
				key, site.name, g.goName(req, x.Add), g.goName(req, x.Remove))})
			sites++
			continue
		}
		goName := g.goName(req, x.Field)
		target := site.name + "." + goName
		code := ""
		if with, ok := pick(g.rules.SendOnChange, x); ok && req == x.Update {
			var keys []string
			for _, w := range with {
				keys = append(keys, strconv.Quote(strings.ReplaceAll(w, "-", "_")))
			}
			code = fmt.Sprintf("if d.HasChanges(%s) {\n%s\n}\n", strings.Join(keys, ", "), k.send(target, "d.Get("+strconv.Quote(key)+")"))
		} else if required {
			code = k.send(target, "d.Get("+strconv.Quote(key)+")") + "\n"
		} else if strings.TrimPrefix(x.Type, "*") == "bool" && (fresh || defaultWords.MatchString(x.Doc)) {
			// false is a choice too, so it is sent when the config sets it
			code = fmt.Sprintf("if v, ok := common.ConfiguredBool(d, %q); ok {\ncommon.GetAkeylessPtr(&%s, v)\n}\n", key, target)
		} else {
			cond := "ok"
			if req == x.Update {
				cond = "ok || d.HasChange(" + strconv.Quote(key) + ")"
				if when, found := pick(g.rules.OnlyWhen, x); found {
					other, value, _ := strings.Cut(when, "=")
					cond = fmt.Sprintf("(%s) && common.Applies(d, %q, %q, %q)", cond, key, strings.ReplaceAll(other, "-", "_"), value)
				}
			}
			code = fmt.Sprintf("if v, ok := d.GetOk(%q); %s {\n%s\n}\n", key, cond, k.send(target, "v"))
		}
		edits = append(edits, edit{site.pos, site.pos, code})
		sites++
	}
	if sites == 0 {
		return nil, "no request to send it with"
	}

	read, reason := g.readBack(s, x, key, k)
	if reason != "" {
		if !fresh {
			return nil, reason
		}
		check("sent, but not read back: " + reason)
	}
	edits = append(edits, read...)

	doc := strings.TrimRight(x.Doc, ". ")
	if better, ok := pick(g.rules.Describe, x); ok {
		doc = better
	}
	if doc == "" {
		if !fresh {
			return nil, "the SDK has no description"
		}
		if doc = g.knownDoc(x.File, key); doc == "" {
			doc = strings.ToUpper(key[:1]) + strings.ReplaceAll(key[1:], "_", " ")
			check("the SDK has no description")
		}
	}
	if required {
		entry := fmt.Sprintf("%q: {\nType: schema.%s,\nRequired: true,\n", key, k.schema)
		if secret {
			entry += "Sensitive: true,\n"
		}
		if immutable {
			entry += "ForceNew: true,\n"
		}
		return append(edits, s.schemaEnd(fields, entry+fmt.Sprintf("Description: %q,\n},\n", doc))), ""
	}
	entry := fmt.Sprintf("%q: {\nType: schema.%s,\nOptional: true,\n", key, k.schema)
	if secret {
		entry += "Sensitive: true,\n"
	}
	// a default would change the items that exist already, so only new resources can have one
	def, hasDefault := pick(g.rules.Defaults, x)
	hasDefault = hasDefault && fresh
	if !hasDefault {
		doc += ". If omitted, the stored value is kept"
	}
	entry += fmt.Sprintf("Description: %q,\n", doc)
	if k.elem != "" {
		entry += "Elem: " + k.elem + ",\n"
	}
	if immutable {
		entry += "ForceNew: true,\n"
	}
	if hasDefault {
		return append(edits, s.schemaEnd(fields, entry+fmt.Sprintf("Default: %q,\n},\n", def))), ""
	}
	keep := "KeepWhenUnset"
	if c, _ := pick(g.rules.Convert, x); c == "nanoseconds" {
		keep = "KeepDurationWhenUnset"
	}
	entry += fmt.Sprintf("DiffSuppressFunc: common.%s(%q),\n},\n", keep, key)
	return append(edits, s.schemaEnd(fields, entry)), ""
}

// knownSecret tells whether the other resources mark a field as sensitive, when they all agree.
func (g *generator) knownSecret(key string) (secret, known bool) {
	for i, k := range g.known[key] {
		if i > 0 && k.sensitive != secret {
			return false, false
		}
		secret, known = k.sensitive, true
	}
	return secret, known
}

// knownDoc returns the description that another resource of the same family has for a field.
func (g *generator) knownDoc(file, key string) string {
	for _, k := range g.known[key] {
		if k.doc != "" && familyOf(k.file) == familyOf(file) {
			return strings.TrimRight(k.doc, ". ")
		}
	}
	return ""
}

func (g *generator) goName(req, field string) string {
	for n, f := range g.sdk[req] {
		if f.Name == field {
			return n
		}
	}
	return ""
}

// schemaEnd adds an entry after the last one of the schema.
func (s *source) schemaEnd(fields *ast.CompositeLit, entry string) edit {
	last, end := s.at(fields.Elts[len(fields.Elts)-1].End()), s.at(fields.Rbrace)
	if !strings.Contains(string(s.text[last:end]), ",") {
		for _, e := range s.edits {
			if e.pos == last {
				return edit{last, last, "\n" + entry}
			}
		}
		return edit{last, last, ",\n" + entry}
	}
	return edit{end, end, entry}
}

type site struct {
	name string
	pos  int
	fn   string
}

// action returns the function of a resource action, which is set as Read or as ReadContext.
func (s *source) action(name string) ast.Expr {
	if fn := value(s.res, name); fn != nil {
		return fn
	}
	return value(s.res, name+"Context")
}

// hasConfig reports whether a function gets the resource data as d.
func hasConfig(fn *ast.FuncDecl) bool {
	for _, p := range fn.Type.Params.List {
		for _, name := range p.Names {
			if name.Name == "d" {
				return true
			}
		}
	}
	return false
}

// sendSite finds the one statement that sends a request: _, _, err := client.X(ctx).Body(body).Execute()
// When there are more, it takes the one in the Create or Update function of the resource.
func (s *source) sendSite(req, action string) (site, string) {
	var found []site
	for _, fn := range s.funcs {
		vars := map[string]string{}
		ast.Inspect(fn, func(n ast.Node) bool {
			block, ok := n.(*ast.BlockStmt)
			if !ok {
				return true
			}
			for _, st := range block.List {
				as, ok := st.(*ast.AssignStmt)
				if !ok {
					continue
				}
				if len(as.Lhs) == 1 && len(as.Rhs) == 1 {
					if id, ok := as.Lhs[0].(*ast.Ident); ok {
						if name, _ := sdkLiteral(as.Rhs[0], s.alias); name != "" {
							vars[id.Name] = name
						}
					}
				}
				if len(as.Rhs) != 1 {
					continue
				}
				if _, body := sdkCall(as.Rhs[0]); body != nil {
					if id, ok := body.(*ast.Ident); ok && vars[id.Name] == req {
						found = append(found, site{id.Name, s.at(st.Pos()), fn.Name.Name})
					}
				}
			}
			return true
		})
	}
	if len(found) > 1 {
		if id, ok := s.action(action).(*ast.Ident); ok {
			var main []site
			for _, f := range found {
				if f.fn == id.Name {
					main = append(main, f)
				}
			}
			found = main
		}
	}
	switch len(found) {
	case 1:
		if !hasConfig(s.funcs[found[0].fn]) {
			return site{}, found[0].fn + " sends " + req + " but does not get d"
		}
		return found[0], ""
	case 0:
		return site{}, "cannot find where " + req + " is sent"
	}
	return site{}, req + " is sent in more than one place"
}

// sdkCall matches client.Method(ctx).Body(body).Execute().
func sdkCall(e ast.Expr) (string, ast.Expr) {
	exec, ok := e.(*ast.CallExpr)
	if !ok || calledName(exec) != "Execute" {
		return "", nil
	}
	body, ok := exec.Fun.(*ast.SelectorExpr).X.(*ast.CallExpr)
	if !ok || calledName(body) != "Body" || len(body.Args) != 1 {
		return "", nil
	}
	sel, ok := body.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", nil
	}
	method, ok := sel.X.(*ast.CallExpr)
	if !ok {
		return "", nil
	}
	return calledName(method), body.Args[0]
}

// readBack looks for the field in the parts of the response that the Read function already uses.
// It writes the code only when there is exactly one match.
func (g *generator) readBack(s *source, x gap, key string, k kind) ([]edit, string) {
	if _, ok := pick(g.rules.NotReturned, x); ok {
		return nil, ""
	}
	id, ok := s.action("Read").(*ast.Ident)
	if !ok || s.funcs[id.Name] == nil {
		return nil, "no Read function in this file"
	}
	read := s.funcs[id.Name]
	fail := ""
	if res := read.Type.Results; res != nil && len(res.List) == 1 {
		switch types.ExprString(res.List[0].Type) {
		case "error":
			fail = "return err"
		case "diag.Diagnostics":
			fail = "return common.DiagnosticsFromErr(err)"
		}
	}
	if fail == "" {
		return nil, "the Read function does not return only an error"
	}
	roots, parts := g.responseParts(s, read)
	for _, path := range g.fresh[x.File].parts {
		for name, r := range roots {
			if expr, p, ok := g.follow(name, r, path); ok {
				parts[expr] = p
			}
		}
	}

	want := strings.Split(x.Field, ".")
	if as, ok := pick(g.rules.ReadAs, x); ok {
		want = strings.Split(as, ".")
	}
	found := map[string]readMatch{}
	for expr, p := range parts {
		if m, ok := g.lookup(p, expr, want); ok {
			found[m.expr] = m
		}
	}
	if len(found) == 0 {
		for name, r := range roots {
			if inValue, _ := pick(g.rules.ReadFromValue, x); inValue != "" && strings.HasPrefix(r.typ, "map[string]") {
				return []edit{{r.pos, r.pos, fmt.Sprintf("\nif err := common.%s(d, %q, %s[\"value\"], %q); err != nil {\n%s\n}", map[bool]string{true: "SetTextFromSecretValue", false: "SetFromSecretValue"}[k.schema == "TypeString"], key, name, inValue, fail)}}, ""
			}
		}
		return nil, "the API does not return it where Read looks"
	}
	if len(found) > 1 {
		var where []string
		for e := range found {
			where = append(where, e)
		}
		sort.Strings(where)
		return nil, "returned in more than one place: " + strings.Join(where, ", ")
	}
	for _, m := range found {
		wrap := k.read[m.typ]
		convert, _ := pick(g.rules.Convert, x)
		number := m.typ == "int64" || m.typ == "int32"
		if convert == "nanoseconds" && k.schema == "TypeString" && m.typ == "int64" {
			wrap = "common.DurationText(%s)"
		} else if convert == "number" && k.schema == "TypeString" && number {
			wrap = "common.NumberText(int64(%s))"
		}
		if with, ok := pick(g.rules.ReadWith, x); ok {
			wrap = with
		}
		if wrap == "" {
			return nil, "sent as " + x.Type + " but returned as " + m.typ
		}
		if from, _ := pick(g.rules.ReadValues, x); len(from) > 0 {
			var pairs []string
			for a, b := range from {
				pairs = append(pairs, fmt.Sprintf("%q: %q", a, b))
			}
			sort.Strings(pairs)
			wrap = "common.Translate(" + wrap + ", map[string]string{" + strings.Join(pairs, ", ") + "})"
		}
		code := fmt.Sprintf("if err := d.Set(%q, %s); err != nil {\n%s\n}\n", key, fmt.Sprintf(wrap, m.expr), fail)
		i := strings.LastIndex(m.expr, ".Get")
		_, fresh := g.fresh[x.File]
		flag := strings.HasPrefix(wrap, "strconv")
		if in := m.expr[:i]; (flag || fresh) && in != m.root {
			m.guards = append(m.guards, in)
		}
		if flag {
			// no value is not the same as false
			m.guards = append(m.guards, m.expr[:i+1]+strings.TrimSuffix(m.expr[i+4:], "()"))
		}
		if len(m.guards) > 0 {
			code = "if " + strings.Join(m.guards, " != nil && ") + " != nil {\n" + code + "}\n"
		}
		pos := roots[m.root].pos
		edits := []edit{{pos, pos, "\n" + strings.TrimSuffix(code, "\n")}}
		if strings.HasPrefix(wrap, "strconv") {
			edits = append(edits, s.importEdit("strconv")...)
		}
		return edits, ""
	}
	return nil, ""
}

type readMatch struct {
	expr, typ, root string
	guards          []string
}

// lookup finds a field, or a path of fields such as scim_settings.enabled, in one part of the response.
func (g *generator) lookup(p part, expr string, want []string) (readMatch, bool) {
	typ, guards := p.typ, append([]string{}, p.guards...)
	for i, w := range want {
		name := ""
		for n, f := range g.sdk[typ] {
			if plain(f.Name) == plain(w) || plain(n) == plain(w) {
				name = n
			}
		}
		if name == "" {
			return readMatch{}, false
		}
		f := g.sdk[typ][name]
		typ = strings.TrimPrefix(f.Type, "*")
		if i == len(want)-1 {
			return readMatch{expr + ".Get" + name + "()", typ, p.root, guards}, true
		}
		if expr != p.root {
			guards = append(guards, expr)
		}
		expr += "." + name
	}
	return readMatch{}, false
}

// readOnly adds a field that the server sets and that cannot be sent.
func (g *generator) readOnly(s *source, x gap, k kind) ([]edit, string) {
	key := strings.ReplaceAll(x.Field, "-", "_")
	read, reason := g.readBack(s, x, key, k)
	if reason != "" {
		return nil, reason
	}
	fields, ok := value(s.res, "Schema").(*ast.CompositeLit)
	if !ok {
		return nil, "the schema is not written in this file"
	}
	about, _ := pick(g.rules.ReadOnly, x)
	entry := fmt.Sprintf("%q: {\nType: schema.%s,\nComputed: true,\nDescription: %q,\n},\n", key, k.schema, about)
	return append(read, s.schemaEnd(fields, entry)), ""
}

func (s *source) importEdit(path string) []edit {
	for _, i := range s.file.Imports {
		if i.Path.Value == strconv.Quote(path) {
			return nil
		}
	}
	first := s.at(s.file.Imports[0].Pos())
	for _, e := range s.edits {
		if e.pos == first {
			return nil
		}
	}
	return []edit{{first, first, strconv.Quote(path) + "\n"}}
}

// follow walks from a reply to a struct inside it: Value.WebTargetDetails.
func (g *generator) follow(name string, r root, path string) (string, part, bool) {
	expr, p := name, part{typ: r.typ, root: name}
	for _, step := range strings.Split(path, ".") {
		f, ok := g.sdk[p.typ][step]
		if !ok {
			return "", part{}, false
		}
		if expr != name {
			p.guards = append(p.guards, expr)
		}
		expr += "." + step
		p.typ = strings.TrimPrefix(f.Type, "*")
	}
	return expr, p, true
}

func plain(s string) string {
	return strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(s))
}

// root is a variable that holds the reply of an API call, and the place right after its error check.
type root struct {
	typ string
	pos int
}

// part is a struct inside a reply. guards are the pointers to check before reading it.
type part struct {
	typ, root string
	guards    []string
}

// responseParts returns the replies that Read gets, and the structs inside them that it uses. A variable
// that points into a reply is written as the full path from the reply.
func (g *generator) responseParts(s *source, fn *ast.FuncDecl) (map[string]root, map[string]part) {
	roots := map[string]root{}
	for i, st := range fn.Body.List {
		as, ok := st.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 || len(as.Lhs) < 2 || i+1 >= len(fn.Body.List) {
			continue
		}
		id, ok := as.Lhs[0].(*ast.Ident)
		if !ok || id.Name == "_" {
			continue
		}
		check, ok := fn.Body.List[i+1].(*ast.IfStmt)
		if !ok || types.ExprString(check.Cond) != "err != nil" {
			continue
		}
		typ := ""
		if method, body := sdkCall(as.Rhs[0]); body != nil {
			typ = g.responses[method]
		} else if call, ok := as.Rhs[0].(*ast.CallExpr); ok {
			typ = g.returns[calledName(call)]
		}
		if typ != "" {
			roots[id.Name] = root{typ, s.at(check.End())}
		}
	}

	// path of an expression from its reply: rOut.Value.WebTargetDetails
	alias := map[string]ast.Expr{}
	clash := map[string]bool{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok && as.Tok == token.DEFINE && len(as.Lhs) == 1 && len(as.Rhs) == 1 {
			if id, ok := as.Lhs[0].(*ast.Ident); ok {
				if old, had := alias[id.Name]; had && types.ExprString(old) != types.ExprString(as.Rhs[0]) {
					clash[id.Name] = true
				}
				alias[id.Name] = as.Rhs[0]
			}
		}
		return true
	})
	var resolve func(e ast.Expr, depth int) (string, part, bool)
	resolve = func(e ast.Expr, depth int) (string, part, bool) {
		if depth > 20 {
			return "", part{}, false
		}
		switch t := e.(type) {
		case *ast.Ident:
			if r, ok := roots[t.Name]; ok {
				return t.Name, part{typ: r.typ, root: t.Name}, true
			}
			if to, ok := alias[t.Name]; ok && !clash[t.Name] {
				return resolve(to, depth+1)
			}
		case *ast.ParenExpr:
			return resolve(t.X, depth+1)
		case *ast.StarExpr:
			return resolve(t.X, depth+1)
		case *ast.SelectorExpr:
			expr, p, ok := resolve(t.X, depth+1)
			if !ok {
				return "", part{}, false
			}
			f, ok := g.sdk[p.typ][t.Sel.Name]
			if !ok {
				return "", part{}, false
			}
			guards := append([]string{}, p.guards...)
			if expr != p.root {
				guards = append(guards, expr)
			}
			return expr + "." + t.Sel.Name, part{strings.TrimPrefix(f.Type, "*"), p.root, guards}, true
		}
		return "", part{}, false
	}
	parts := map[string]part{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok {
			if expr, p, ok := resolve(e, 0); ok && g.sdk[p.typ] != nil {
				parts[expr] = p
			}
		}
		return true
	})
	return roots, parts
}
