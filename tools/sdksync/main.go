// sdksync lists what the Akeyless Go SDK supports and the provider does not send yet.
// With -write it also writes the code of the new fields. It never guesses: what it cannot decide
// is listed for a person, whose decision goes into rules.json.
//
// Usage: go run ./tools/sdksync -from <akeyless-go folder> -to <akeyless-go folder> [-old] [-json] [-write]
//
// -from is the version the provider uses today. What it already had is an older gap: it is only
// counted, or listed with -old.
package main

import (
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
)

//go:embed rules.json
var rulesFile []byte

type rules struct {
	IgnoreFields    map[string]string            `json:"ignore_fields"`
	GenericRequests map[string]string            `json:"generic_requests"`
	IgnoreStructs   []string                     `json:"ignore_structs_containing"`
	Secret          map[string]bool              `json:"secret"`
	ReadAs          map[string]string            `json:"read_as"`
	ReadFromValue   map[string]string            `json:"read_from_value"`
	ReadValues      map[string]map[string]string `json:"read_values"`
	Describe        map[string]string            `json:"describe"`
	NotReturned     map[string]string            `json:"not_returned"`
	Immutable       map[string]string            `json:"immutable"`
	ReadOnly        map[string]string            `json:"read_only"`
	Ordered         map[string]string            `json:"ordered"`
	Convert         map[string]string            `json:"convert"`
	Skip            map[string]string            `json:"skip"`
	ReadWith        map[string]string            `json:"read_with"`
	SendOnChange    map[string][]string          `json:"send_on_change"`
	OnlyWhen        map[string]string            `json:"only_when"`
	Defaults        map[string]string            `json:"defaults"`
	Families        map[string]family            `json:"families"`
	Names           map[string]string            `json:"names"`
	NoResource      map[string]string            `json:"no_resource"`
	CoveredBy       map[string]string            `json:"covered_by"`
}

// gap is one SDK field that a resource does not send.
type gap struct {
	File     string `json:"file"`
	Field    string `json:"field"`
	Type     string `json:"type"`
	Doc      string `json:"doc,omitempty"`
	Create   string `json:"create,omitempty"`
	Update   string `json:"update,omitempty"`
	InSchema bool   `json:"in_schema"`
	Note     string `json:"note,omitempty"`
	// Add and Remove are the update fields of a list that is updated by its changes: tags, add-tag, rm-tag.
	Add    string `json:"add,omitempty"`
	Remove string `json:"remove,omitempty"`
}

// removedField is a field that the provider sends and the SDK no longer has.
type removedField struct{ File, Struct, GoName string }

type report struct {
	removedFields []removedField

	Missing     []gap    `json:"missing"`
	Old         []gap    `json:"older_gaps"`
	NewStructs  []string `json:"requests_without_resource"`
	OldRequests []string `json:"older_requests_without_resource"`
	Removed     []string `json:"removed_from_sdk"`

	added   []newResource // written by this run
	covered []stop        // new requests for what the provider already has
	left    []stop        // new in the SDK and not written
}

func main() {
	from := flag.String("from", "", "folder of the akeyless-go version the provider uses now")
	to := flag.String("to", "", "folder of the akeyless-go version to sync to")
	old := flag.Bool("old", false, "also list the older gaps")
	provider := flag.String("provider", "akeyless", "folder of the provider code")
	write := flag.Bool("write", false, "write the code of the new fields; what is not certain is listed instead")
	reportFile := flag.String("report", "", "with -write, also write the result as Markdown to this file")
	asJSON := flag.Bool("json", false, "print JSON")
	flag.Parse()

	rep, err := run(*from, *to, *provider, *write)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sdksync:", err)
		os.Exit(1)
	}
	if *write {
		if err := generate(rep, *from, *to, *provider, *reportFile); err != nil {
			fmt.Fprintln(os.Stderr, "sdksync:", err)
			os.Exit(1)
		}
		return
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}
	print(rep, *old)
}

func generate(rep *report, fromDir, toDir, providerDir, reportFile string) error {
	g := &generator{dir: providerDir, fresh: map[string]newResource{}}
	for _, res := range rep.added {
		g.fresh[res.File] = res
	}
	if err := json.Unmarshal(rulesFile, &g.rules); err != nil {
		return err
	}
	var err error
	if g.before, err = loadSDK(fromDir); err != nil {
		return err
	}
	if g.sdk, err = loadSDK(toDir); err != nil {
		return err
	}
	if g.responses, err = loadResponses(toDir); err != nil {
		return err
	}
	code, err := loadProvider(providerDir)
	if err != nil {
		return err
	}
	g.returns, g.others, g.known = code.returns, code.others, code.known
	if err := g.removeFields(rep.removedFields); err != nil {
		return err
	}
	if err := g.run(rep.Missing); err != nil {
		return err
	}
	sort.Strings(g.deprecated)
	for _, d := range g.deprecated {
		fmt.Println("deprecated:", d)
	}
	fmt.Printf("written: %d fields\nstopped: %d fields, a person must decide\n", len(g.written), len(g.stops))
	for _, s := range g.stops {
		fmt.Printf("  %-42s %-28s %s\n", s.File, s.Field, s.Reason)
	}
	fmt.Printf("new resources: %d\n", len(rep.added))
	for _, r := range rep.added {
		fmt.Println("  " + r.Name)
	}
	fmt.Printf("to check in the new resources: %d\n", len(g.checks))
	for _, s := range g.checks {
		fmt.Printf("  %-42s %-28s %s\n", s.File, s.Field, s.Reason)
	}
	fmt.Printf("new in the SDK, not written: %d\n", len(rep.left))
	for _, s := range rep.left {
		fmt.Printf("  %-42s %s\n", s.File, s.Reason)
	}
	fmt.Printf("already in the provider under another name: %d\n", len(rep.covered))
	for _, s := range rep.covered {
		fmt.Printf("  %-42s %s\n", s.File, s.Reason)
	}
	if reportFile != "" {
		return os.WriteFile(reportFile, []byte(markdown(rep, g)), 0o644)
	}
	return nil
}

// markdown is the description of the sync pull request.
func markdown(rep *report, g *generator) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## A person must decide (%d)\n\n", len(g.stops))
	if len(g.stops) == 0 {
		b.WriteString("Nothing.\n")
	} else {
		b.WriteString("The script did not write these fields. Add the decision to `tools/sdksync/rules.json` and run the sync again, or write the field by hand.\n\n| Resource | Field | Why it stopped |\n|---|---|---|\n")
		for _, s := range g.stops {
			fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", resourceName(s.File), s.Field, s.Reason)
		}
	}
	if len(rep.left) > 0 {
		fmt.Fprintf(&b, "\n## New in the SDK, not written (%d)\n\n| Request | Why |\n|---|---|\n", len(rep.left))
		for _, s := range rep.left {
			fmt.Fprintf(&b, "| `%s` | %s |\n", s.File, s.Reason)
		}
	}
	if len(rep.covered) > 0 {
		fmt.Fprintf(&b, "\n## New requests for what the provider already has (%d)\n\n| Request | In the provider |\n|---|---|\n", len(rep.covered))
		for _, s := range rep.covered {
			fmt.Fprintf(&b, "| `%s` | %s |\n", s.File, s.Reason)
		}
	}
	if len(rep.added) > 0 {
		fmt.Fprintf(&b, "\n## New resources (%d)\n\n", len(rep.added))
		for _, r := range rep.added {
			fmt.Fprintf(&b, "- `%s`\n", r.Name)
		}
		if len(g.checks) > 0 {
			b.WriteString("\nPlease check these fields. They were written in the safe way, because the SDK does not say enough:\n\n| Resource | Field | What to check |\n|---|---|---|\n")
			for _, s := range g.checks {
				fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", resourceName(s.File), s.Field, s.Reason)
			}
		}
	}
	fields := map[string][]string{}
	var names []string
	for _, w := range g.written {
		if fields[w.Field] == nil {
			names = append(names, w.Field)
		}
		fields[w.Field] = append(fields[w.Field], "`"+resourceName(w.File)+"`")
	}
	sort.Strings(names)
	fmt.Fprintf(&b, "\n## Written by the script (%d)\n\n| Field | Resources |\n|---|---|\n", len(g.written))
	for _, n := range names {
		fmt.Fprintf(&b, "| `%s` | %s |\n", n, strings.Join(fields[n], ", "))
	}
	if len(g.deprecated) > 0 {
		b.WriteString("\n## Gone from the SDK\n\nKept in the schema as deprecated, and no longer sent.\n\n")
		for _, d := range g.deprecated {
			fmt.Fprintf(&b, "- `%s`\n", strings.TrimPrefix(d, "resource_"))
		}
	}
	fmt.Fprintf(&b, "\nNot in this pull request: %d fields and %d create requests that older SDK versions already had.\n", len(rep.Old), len(rep.OldRequests))
	return b.String()
}

func resourceName(file string) string {
	return strings.TrimSuffix(strings.TrimPrefix(file, "resource_"), ".go")
}

func run(fromDir, toDir, providerDir string, write bool) (*report, error) {
	var r rules
	if err := json.Unmarshal(rulesFile, &r); err != nil {
		return nil, fmt.Errorf("rules.json: %w", err)
	}
	before, err := loadSDK(fromDir)
	if err != nil {
		return nil, err
	}
	sdk, err := loadSDK(toDir)
	if err != nil {
		return nil, err
	}
	code, err := loadProvider(providerDir)
	if err != nil {
		return nil, err
	}
	rep := compare(before, sdk, code, r)
	if !write || len(rep.NewStructs) == 0 {
		return rep, nil
	}
	added, left, covered, err := addResources(rep.NewStructs, sdk, r, providerDir)
	if err != nil {
		return nil, err
	}
	if code, err = loadProvider(providerDir); err != nil {
		return nil, err
	}
	rep = compare(before, sdk, code, r)
	rep.added, rep.left, rep.covered = added, left, covered
	return rep, nil
}

func compare(before, sdk map[string]map[string]sdkField, code *providerCode, r rules) *report {
	rep := &report{}

	// A file can build the same request twice (for example create in two branches): a field counts
	// as sent when any of them sets it.
	type key struct{ file, name, kind string }
	merged := map[key]map[string]bool{}
	for _, req := range code.requests {
		k := key{req.File, req.Struct, req.Kind}
		if merged[k] == nil {
			merged[k] = map[string]bool{}
		}
		for f := range req.Set {
			merged[k][f] = true
		}
	}

	type gapKey struct{ file, field string }
	gaps := map[gapKey]*gap{}
	isNew := map[gapKey]bool{}
	kinds := map[string]map[string]bool{}
	order := make([]key, 0, len(merged))
	for k := range merged {
		order = append(order, k)
	}
	// create comes first, so its type and description are the ones of the field
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		return a.file+"\x00"+a.kind+"\x00"+a.name < b.file+"\x00"+b.kind+"\x00"+b.name
	})
	for _, k := range order {
		set := merged[k]
		fields, ok := sdk[k.name]
		if !ok {
			rep.Removed = append(rep.Removed, fmt.Sprintf("%s: %s is gone from the SDK", k.file, k.name))
			continue
		}
		if kinds[k.file] == nil {
			kinds[k.file] = map[string]bool{}
		}
		kinds[k.file][k.kind] = true
		for goName := range set {
			if _, ok := fields[goName]; !ok && isField(goName) {
				rep.Removed = append(rep.Removed, fmt.Sprintf("%s: %s.%s is gone from the SDK", k.file, k.name, goName))
				rep.removedFields = append(rep.removedFields, removedField{k.file, k.name, goName})
			}
		}
		for goName, f := range fields {
			if set[goName] || f.Deprecated || r.IgnoreFields[f.Name] != "" {
				continue
			}
			inSchema := code.schema[k.file][strings.ReplaceAll(f.Name, "-", "_")]
			if r.GenericRequests[k.name] != "" && !inSchema {
				continue
			}
			gk := gapKey{k.file, f.Name}
			if _, had := before[k.name][goName]; !had {
				isNew[gk] = true
			}
			g := gaps[gk]
			if g == nil {
				g = &gap{File: k.file, Field: f.Name, Type: f.Type, Doc: f.Doc, InSchema: inSchema}
				gaps[gk] = g
			}
			if strings.TrimPrefix(g.Type, "*") != strings.TrimPrefix(f.Type, "*") {
				g.Note = "create and update use different types: " + g.Type + ", " + f.Type
			}
			if k.kind == "create" {
				g.Create, g.Type = k.name, f.Type
			} else {
				g.Update = k.name
			}
		}
	}
	// a list that create takes whole (tags) and update takes as changes (add-tag, rm-tag) is one field
	for gk, g := range gaps {
		one := strings.TrimSuffix(gk.field, "s")
		add, rm := gapKey{gk.file, "add-" + one}, gapKey{gk.file, "rm-" + one}
		if one == gk.field || g.Update != "" || gaps[add] == nil || gaps[rm] == nil || gaps[add].Update != gaps[rm].Update {
			continue
		}
		if g.Type != "[]string" || gaps[add].Type != g.Type || gaps[rm].Type != g.Type {
			continue
		}
		g.Update, g.Add, g.Remove = gaps[add].Update, add.field, rm.field
		delete(gaps, add)
		delete(gaps, rm)
	}
	for gk, g := range gaps {
		if g.Note == "" && !g.InSchema && kinds[g.File]["create"] && kinds[g.File]["update"] {
			if g.Create == "" {
				g.Note = "only in the update request"
			} else if g.Update == "" {
				g.Note = "only in the create request"
			}
		}
		if isNew[gk] {
			rep.Missing = append(rep.Missing, *g)
		} else {
			rep.Old = append(rep.Old, *g)
		}
	}
	for _, list := range [][]gap{rep.Missing, rep.Old} {
		sort.Slice(list, func(i, j int) bool {
			return list[i].File+"\x00"+list[i].Field < list[j].File+"\x00"+list[j].Field
		})
	}

	for name := range sdk {
		if !strings.Contains(name, "Create") || code.used[name] || sdk[name]["Token"].Name == "" || ignored(name, r.IgnoreStructs) {
			continue
		}
		if _, had := before[name]; had {
			rep.OldRequests = append(rep.OldRequests, name)
		} else {
			rep.NewStructs = append(rep.NewStructs, name)
		}
	}
	sort.Strings(rep.NewStructs)
	sort.Strings(rep.OldRequests)
	sort.Strings(rep.Removed)
	return rep
}

// isField leaves out methods that are called on the request, like GetName or HasName.
func isField(name string) bool {
	for _, p := range []string{"Get", "Has", "Unset", "Marshal", "ToMap"} {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}

func ignored(name string, parts []string) bool {
	for _, p := range parts {
		if strings.Contains(name, p) {
			return true
		}
	}
	return false
}

func print(rep *report, old bool) {
	fmt.Println("# New SDK fields the provider does not send")
	files := printGaps(rep.Missing)
	fmt.Printf("\n# New create requests without a resource\n\n  %s\n", strings.Join(rep.NewStructs, "\n  "))
	if len(rep.Removed) > 0 {
		fmt.Printf("\n# Used by the provider but gone from the SDK\n\n  %s\n", strings.Join(rep.Removed, "\n  "))
	}
	if old {
		fmt.Println("\n# Older gaps")
		printGaps(rep.Old)
		fmt.Printf("\n# Older create requests without a resource\n\n  %s\n", strings.Join(rep.OldRequests, "\n  "))
	}
	fmt.Printf("\nnew: %d fields in %d resources, %d create requests; older gaps: %d fields, %d create requests\n",
		len(rep.Missing), files, len(rep.NewStructs), len(rep.Old), len(rep.OldRequests))
}

func printGaps(gaps []gap) int {
	files := map[string]bool{}
	for _, g := range gaps {
		if !files[g.File] {
			files[g.File] = true
			fmt.Printf("\n%s\n", g.File)
		}
		note := g.Note
		if note != "" {
			note = "  [" + note + "]"
		}
		fmt.Printf("  %-34s %-20s%s\n", g.Field, g.Type, note)
	}
	return len(files)
}
