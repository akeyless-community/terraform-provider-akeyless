package akeyless

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"github.com/stretchr/testify/require"
)

// planChange returns the planned change from the state attrs to the config cfg, or nil when there is none.
func planChange(t *testing.T, r *schema.Resource, attrs map[string]string, cfg map[string]interface{}) *terraform.InstanceDiff {
	t.Helper()
	state := &terraform.InstanceState{ID: "/x", Attributes: attrs}
	diff, err := r.SimpleDiff(context.Background(), state, terraform.NewResourceConfigRaw(cfg), nil)
	require.NoError(t, err)
	return diff
}

// An update of another field must send the stored custom fields, or the API removes them.
func TestTargetWebUpdateSendsCustomField(t *testing.T) {
	var body struct {
		Url         string            `json:"url"`
		CustomField map[string]string `json:"custom-field"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	cfg := akeyless_api.NewConfiguration()
	cfg.Servers = akeyless_api.ServerConfigurations{{URL: srv.URL}}
	token := "t"
	meta := &providerMeta{client: akeyless_api.NewAPIClient(cfg).V2Api, token: &token}

	r := resourceWebTarget()
	attrs := map[string]string{"name": "/x", "url": "https://old.com", "custom_field.%": "1", "custom_field.otpauth": "seed"}
	diff := planChange(t, r, attrs, map[string]interface{}{
		"name": "/x", "url": "https://new.com", "custom_field": map[string]interface{}{"otpauth": "seed"},
	})
	d, err := schema.InternalMap(r.Schema).Data(&terraform.InstanceState{ID: "/x", Attributes: attrs}, diff)
	require.NoError(t, err)

	require.NoError(t, r.Update(d, meta))
	require.Equal(t, "https://new.com", body.Url)
	require.Equal(t, map[string]string{"otpauth": "seed"}, body.CustomField)
}

func TestPkiCertIssuerScepTargetIgnoresLeadingSlash(t *testing.T) {
	change := func(target string) *terraform.ResourceAttrDiff {
		diff := planChange(t, resourcePKICertIssuer(), map[string]string{"name": "/x", "ttl": "300", "scep_azure_target": "azure-target"},
			map[string]interface{}{"name": "/x", "ttl": "300", "scep_azure_target": target})
		if diff == nil {
			return nil
		}
		return diff.Attributes["scep_azure_target"]
	}
	require.Nil(t, change("/azure-target"))
	require.True(t, change("/other-target").RequiresNew)
}

func TestAuthMethodScimPlan(t *testing.T) {
	for name, r := range map[string]*schema.Resource{"oidc": resourceAuthMethodOidc(), "saml": resourceAuthMethodSaml()} {
		t.Run(name, func(t *testing.T) {
			attrs := map[string]string{"scim_gateway_url": "https://gw.example.com:8000", "scim_bearer_access_id": "p-1"}
			for _, cfg := range []map[string]interface{}{
				{"scim_gateway_url": "https://gw.example.com:8000/", "scim_bearer_access_id": "p-1"},
				{}, // omitted fields keep the stored values
			} {
				diff := planChange(t, r, attrs, cfg)
				if diff != nil {
					require.NotContains(t, diff.Attributes, "scim_gateway_url")
					require.NotContains(t, diff.Attributes, "scim_bearer_access_id")
				}
			}
		})
	}
}

func TestRotatedSecretProvisionPassphraseRemovalReplaces(t *testing.T) {
	attrs := map[string]string{"name": "/x", "target_name": "/t", "private_key_passphrase": "old"}

	diff := planChange(t, resourceRotatedSecretProvision(), attrs, map[string]interface{}{"name": "/x", "target_name": "/t"})
	require.True(t, diff.RequiresNew())

	diff = planChange(t, resourceRotatedSecretProvision(), attrs,
		map[string]interface{}{"name": "/x", "target_name": "/t", "private_key_passphrase": "new"})
	require.False(t, diff.RequiresNew(), "a new passphrase is updated in place")
}

func TestRotatedSecretAliCloudRotatorTypeReplaces(t *testing.T) {
	plan := func(rotatorType string) *terraform.InstanceDiff {
		return planChange(t, resourceRotatedSecretAliCloud(), map[string]string{"name": "/x", "target_name": "/t", "rotator_type": "access-key"},
			map[string]interface{}{"name": "/x", "target_name": "/t", "rotator_type": rotatorType})
	}
	require.True(t, plan("target").RequiresNew())
	require.False(t, plan("api-key").RequiresNew(), "api-key is an alias of access-key")
}

func TestGenericACMERemovedSettings(t *testing.T) {
	r := resourceGenericACMETarget()
	attrs := map[string]string{
		"name": "/x", "acme_url": "https://acme.example.com", "email": "a@example.com", "acme_challenge": "dns",
		"hosted_zone": "Z1", "dns_resolvers.#": "1", "dns_resolvers.0": "8.8.8.8:53", "acme_ca_certificate": "Y2E=",
	}
	for name, tc := range map[string]struct {
		change map[string]interface{} // nil removes the field from the config
		err    string
	}{
		"other field changed": {map[string]interface{}{"email": "b@example.com"}, ""},
		"setting replaced":    {map[string]interface{}{"hosted_zone": "Z2"}, ""},
		"setting removed":     {map[string]interface{}{"hosted_zone": nil}, "hosted_zone cannot be removed"},
		"list removed":        {map[string]interface{}{"dns_resolvers": nil}, "dns_resolvers cannot be removed"},
		"removed with dns":    {map[string]interface{}{"acme_challenge": "http", "hosted_zone": nil, "dns_resolvers": nil}, ""},
		"certificate removed": {map[string]interface{}{"acme_challenge": "http", "hosted_zone": nil, "dns_resolvers": nil, "acme_ca_certificate": nil}, "acme_ca_certificate cannot be removed"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := map[string]interface{}{
				"name": "/x", "acme_url": "https://acme.example.com", "email": "a@example.com", "acme_challenge": "dns",
				"hosted_zone": "Z1", "dns_resolvers": []interface{}{"8.8.8.8:53"}, "acme_ca_certificate": "Y2E=",
			}
			for k, v := range tc.change {
				if v == nil {
					delete(cfg, k)
				} else {
					cfg[k] = v
				}
			}
			d, err := schema.InternalMap(r.Schema).Data(&terraform.InstanceState{ID: "/x", Attributes: attrs}, planChange(t, r, attrs, cfg))
			require.NoError(t, err)

			err = checkGenericACMERemovedSettings(d)
			if tc.err == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.err)
			}
		})
	}
}
