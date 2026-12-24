package common

import (
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func TestListChanges(t *testing.T) {
	fields := map[string]*schema.Schema{
		"tags": {Type: schema.TypeSet, Optional: true, Elem: &schema.Schema{Type: schema.TypeString}},
	}
	resource := &schema.Resource{Schema: fields}
	old := schema.TestResourceDataRaw(t, fields, map[string]any{"tags": []any{"prod", "team-a"}})
	old.SetId("x")

	diff, err := resource.Diff(t.Context(), old.State(), terraform.NewResourceConfigRaw(map[string]any{
		"tags": []any{"prod", "team-b"},
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	d, err := schema.InternalMap(fields).Data(old.State(), diff)
	if err != nil {
		t.Fatal(err)
	}

	added, removed := ListChanges(d, "tags")
	if !reflect.DeepEqual(added, []string{"team-b"}) || !reflect.DeepEqual(removed, []string{"team-a"}) {
		t.Fatalf("added %v, removed %v; want [team-b] and [team-a]", added, removed)
	}
}

func TestUnsetValuesStayUnset(t *testing.T) {
	if got := NumberText(0); got != "" {
		t.Errorf("NumberText(0) = %q, want empty", got)
	}
	if got := DurationText(0); got != "" {
		t.Errorf("DurationText(0) = %q, want empty", got)
	}
	if got := DurationText(120e9); got != "2m0s" {
		t.Errorf("DurationText(120e9) = %q, want 2m0s", got)
	}
}

func TestBase64ForState(t *testing.T) {
	for _, c := range []struct{ current, text, want string }{
		{"UEVN", "PEM", "UEVN"}, {"", "PEM", "UEVN"}, {"b2xk", "PEM", "UEVN"}, {"", "", ""},
	} {
		if got := Base64ForState(c.current, c.text); got != c.want {
			t.Errorf("Base64ForState(%q, %q) = %q, want %q", c.current, c.text, got, c.want)
		}
	}
}
