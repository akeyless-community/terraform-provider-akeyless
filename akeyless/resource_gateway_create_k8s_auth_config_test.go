package akeyless

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func TestK8sAuthConfigTLSServerNameSchema(t *testing.T) {
	res, ok := resourceK8sAuthConfig().Schema["k8s_tls_server_name"]
	if !ok {
		t.Fatal("resource schema has no k8s_tls_server_name")
	}
	if res.Type != schema.TypeString {
		t.Errorf("resource k8s_tls_server_name type = %v, want TypeString", res.Type)
	}
	if !res.Optional || res.Required {
		t.Errorf("resource k8s_tls_server_name must be Optional and not Required")
	}

	ds, ok := dataSourceGatewayGetK8sAuthConfig().Schema["k8s_tls_server_name"]
	if !ok {
		t.Fatal("data source schema has no k8s_tls_server_name")
	}
	if ds.Type != schema.TypeString || !ds.Computed {
		t.Errorf("data source k8s_tls_server_name must be a Computed TypeString")
	}
}

// Create and update send the name, removing it from the config sends an empty
// value that clears it, and read follows what the gateway stores.
func TestK8sAuthConfigTLSServerNameRequests(t *testing.T) {
	var sentPath, stored string
	var sent map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/gateway-get-k8s-auth-config" {
			_ = json.NewEncoder(w).Encode(map[string]string{"name": "k1", "k8s_tls_server_name": stored})
			return
		}
		sentPath, sent = r.URL.Path, nil
		_ = json.NewDecoder(r.Body).Decode(&sent)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	cfg := akeyless_api.NewConfiguration()
	cfg.Servers = akeyless_api.ServerConfigurations{{URL: srv.URL}}
	token := "t"
	meta := &providerMeta{client: akeyless_api.NewAPIClient(cfg).V2Api, token: &token}

	data := func(serverName string) *schema.ResourceData {
		raw := map[string]interface{}{"name": "k1", "access_id": "p-1", "k8s_host": "https://k8s.example.com"}
		if serverName != "" {
			raw["k8s_tls_server_name"] = serverName
		}
		return schema.TestResourceDataRaw(t, resourceK8sAuthConfig().Schema, raw)
	}
	check := func(op func(*schema.ResourceData, interface{}) error, d *schema.ResourceData, path, want string) {
		t.Helper()
		if err := op(d, meta); err != nil {
			t.Fatal(err)
		}
		if sentPath != path {
			t.Fatalf("request path = %q, want %q", sentPath, path)
		}
		if got, ok := sent["k8s-tls-server-name"]; !ok || got != want {
			t.Fatalf("%s sent k8s-tls-server-name = %v, want %q", path, got, want)
		}
	}
	check(resourceK8sAuthConfigCreate, data("kubernetes"), "/gateway-create-k8s-auth-config", "kubernetes")
	check(resourceK8sAuthConfigUpdate, data("kube.test"), "/gateway-update-k8s-auth-config", "kube.test")
	check(resourceK8sAuthConfigUpdate, data(""), "/gateway-update-k8s-auth-config", "")

	res := data("kubernetes")
	res.SetId("k1")
	ds := schema.TestResourceDataRaw(t, dataSourceGatewayGetK8sAuthConfig().Schema, map[string]interface{}{"name": "k1"})
	for _, want := range []string{"kube.test", ""} {
		stored = want
		if err := resourceK8sAuthConfigRead(res, meta); err != nil {
			t.Fatal(err)
		}
		if got := res.Get("k8s_tls_server_name"); got != want {
			t.Errorf("resource read = %q, want %q", got, want)
		}
		if err := dataSourceGatewayGetK8sAuthConfigRead(ds, meta); err != nil {
			t.Fatal(err)
		}
		if got := ds.Get("k8s_tls_server_name"); got != want {
			t.Errorf("data source read = %q, want %q", got, want)
		}
	}
}
