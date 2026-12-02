package akeyless

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func TestConvertAraCapabilities(t *testing.T) {
	got := convertAraCapabilities([]string{"ara_allow_access", "future_cap"})
	want := []string{"allow_access", "future_cap"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("convertAraCapabilities() = %v, want %v", got, want)
	}
}

func TestIsValidRuleTypeAcceptsAraRule(t *testing.T) {
	if !isValidRuleType("ara-rule") {
		t.Fatal(`isValidRuleType("ara-rule") = false, want true`)
	}
}

// A failed create must delete the role it created, by name, and leave no id
// behind so Terraform does not store the deleted role in state.
func TestRoleCreateCleansUpOnFailure(t *testing.T) {
	var deleted string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/create-role":
			_, _ = w.Write([]byte(`{}`))
		case "/get-role":
			_, _ = w.Write([]byte(`{"role_name":"r1","rules":{"path_rules":[]}}`))
		case "/set-role-rule":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"rule rejected"}`))
		case "/delete-role":
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			deleted = body.Name
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := akeyless_api.NewConfiguration()
	cfg.Servers = akeyless_api.ServerConfigurations{{URL: srv.URL}}
	client := akeyless_api.NewAPIClient(cfg).V2Api
	token := "t"
	meta := &providerMeta{client: client, token: &token}

	d := schema.TestResourceDataRaw(t, resourceRole().Schema, map[string]interface{}{
		"name": "r1",
		"rules": []interface{}{map[string]interface{}{
			"capability": []interface{}{"read"},
			"path":       "/a/*",
			"rule_type":  "item-rule",
		}},
	})

	diags := resourceRoleCreate(context.Background(), d, meta)
	if !diags.HasError() {
		t.Fatal("create succeeded, want an error")
	}
	if deleted != "r1" {
		t.Fatalf("deleted role %q, want r1", deleted)
	}
	if d.Id() != "" {
		t.Fatalf("id = %q after cleanup, want empty", d.Id())
	}
	if strings.Contains(fmt.Sprint(diags), "failed to be deleted") {
		t.Fatalf("diags report a failed delete: %v", diags)
	}
}

// An unchanged ara-rule must not be deleted and set again on update: the
// server returns ara_allow_access, the config holds allow_access.
func TestExtractRulesToSetKeepsUnchangedAraRule(t *testing.T) {
	d := schema.TestResourceDataRaw(t, resourceRole().Schema, map[string]interface{}{"name": "r1"})

	oldRules := extractRoleRuleOldValues([]akeyless_api.PathRule{{
		Path:         akeyless_api.PtrString("/a/*"),
		Type:         akeyless_api.PtrString("ara-rule"),
		Capabilities: []string{"ara_allow_access"},
	}})
	newRules := []any{map[string]any{
		"capability": []string{"allow_access"},
		"path":       "/a/*",
		"rule_type":  "ara-rule",
	}}

	if toAdd := extractRulesToSet(d, newRules, oldRules); len(toAdd) != 0 {
		t.Errorf("rules to add = %v, want none", toAdd)
	}
	if toDelete := extractRulesToSet(d, oldRules, newRules); len(toDelete) != 0 {
		t.Errorf("rules to delete = %v, want none", toDelete)
	}
}
