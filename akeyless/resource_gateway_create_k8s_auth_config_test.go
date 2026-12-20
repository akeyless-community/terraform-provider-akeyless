package akeyless

import (
	"testing"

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
