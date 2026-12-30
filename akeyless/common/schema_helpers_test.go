package common

import (
	"context"
	"testing"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"github.com/stretchr/testify/require"
)

func helpersTestResource() *schema.Resource {
	s := map[string]*schema.Schema{
		"custom_field":                        CustomFieldSchema(),
		"owner":                               AuthMethodOwnerSchema(),
		"secure_access_allow_port_forwarding": {Type: schema.TypeBool, Optional: true},
		"secure_access_allow_port_forwading":  {Type: schema.TypeBool, Optional: true},
	}
	for _, k := range []string{"scim_enabled", "scim_endpoint", "scim_gateway_url", "scim_bearer_access_id"} {
		s[k] = &schema.Schema{Type: schema.TypeString, Optional: true, Computed: true}
	}
	return &schema.Resource{Schema: s}
}

// stored returns resource data whose state holds attrs and has no pending change.
func stored(attrs map[string]string) *schema.ResourceData {
	return helpersTestResource().Data(&terraform.InstanceState{ID: "x", Attributes: attrs})
}

// planned returns resource data for an update from the state attrs to the config cfg,
// like Terraform passes to Update.
func planned(t *testing.T, attrs map[string]string, cfg map[string]interface{}) *schema.ResourceData {
	r := helpersTestResource()
	state := &terraform.InstanceState{ID: "x", Attributes: attrs}
	diff, err := r.SimpleDiff(context.Background(), state, terraform.NewResourceConfigRaw(cfg), nil)
	require.NoError(t, err)
	d, err := schema.InternalMap(r.Schema).Data(state, diff)
	require.NoError(t, err)
	return d
}

func TestCustomField_CreateSendsOnlyWhenSet(t *testing.T) {
	d := helpersTestResource().Data(nil)
	require.Nil(t, CustomFieldForCreate(d))

	require.NoError(t, d.Set("custom_field", map[string]interface{}{"otpauth": "seed"}))
	require.Equal(t, &map[string]string{"otpauth": "seed"}, CustomFieldForCreate(d))
}

func TestCustomField_UpdateAlwaysSends(t *testing.T) {
	state := map[string]string{"custom_field.%": "1", "custom_field.otpauth": "seed"}
	d := planned(t, state, map[string]interface{}{"custom_field": map[string]interface{}{"otpauth": "seed"}})
	require.Equal(t, &map[string]string{"otpauth": "seed"}, CustomFieldForUpdate(d), "unchanged fields are sent, or the API removes them")

	d = planned(t, state, map[string]interface{}{"custom_field": map[string]interface{}{"otpauth": "new"}})
	require.Equal(t, &map[string]string{"otpauth": "new"}, CustomFieldForUpdate(d))

	// An empty map in the config clears the fields on the server.
	d = planned(t, state, map[string]interface{}{"custom_field": map[string]interface{}{}})
	require.Equal(t, &map[string]string{}, CustomFieldForUpdate(d))
}

func TestSetCustomFieldFromValue(t *testing.T) {
	d := stored(map[string]string{"custom_field.%": "1", "custom_field.team": "blue"})
	require.NoError(t, SetCustomFieldFromValue(d, map[string]any{"custom_fields": map[string]any{"team": "red"}}))
	require.Equal(t, map[string]interface{}{"team": "red"}, d.Get("custom_field"), "an outside change is seen")

	require.NoError(t, SetCustomFieldFromValue(d, map[string]any{"payload": "{}"}))
	require.Empty(t, d.Get("custom_field"), "fields cleared outside are seen")
}

func TestCustomField_EmptyValueShowsNoChange(t *testing.T) {
	r := helpersTestResource()
	hasChange := func(attrs map[string]string, fields map[string]interface{}) bool {
		state := &terraform.InstanceState{ID: "x", Attributes: attrs}
		diff, err := r.SimpleDiff(context.Background(), state, terraform.NewResourceConfigRaw(map[string]interface{}{"custom_field": fields}), nil)
		require.NoError(t, err)
		if diff == nil {
			return false
		}
		_, changed := diff.Attributes["custom_field.%"]
		return changed
	}
	state := map[string]string{"custom_field.%": "1", "custom_field.team": "blue"}
	require.False(t, hasChange(state, map[string]interface{}{"team": "blue", "a": ""}))
	require.False(t, hasChange(map[string]string{}, map[string]interface{}{"a": ""}))
	require.True(t, hasChange(state, map[string]interface{}{"team": "blue", "a": "1"}))
	require.True(t, hasChange(state, map[string]interface{}{}), "{} still removes the stored fields")
}

func TestSetTargetGeneralAttributes(t *testing.T) {
	s := map[string]*schema.Schema{}
	for _, k := range []string{"max_versions", "lock_on_read", "lock_ttl", "rotate_on_unlock"} {
		s[k] = &schema.Schema{Type: schema.TypeString, Optional: true, Computed: true}
	}
	d := schema.TestResourceDataRaw(t, s, map[string]interface{}{"rotate_on_unlock": "true"})
	require.NoError(t, SetTargetGeneralAttributes(d, map[string]interface{}{
		"general": map[string]interface{}{"max_versions": float64(5), "lock_on_read": false, "lock_ttl": float64(30)},
	}))
	require.Equal(t, "5", d.Get("max_versions"))
	require.Equal(t, "false", d.Get("lock_on_read"))
	require.Equal(t, "30", d.Get("lock_ttl"))
	require.Equal(t, "true", d.Get("rotate_on_unlock"), "a missing value is left as is")
	require.NoError(t, SetTargetGeneralAttributes(d, nil))
}

func TestAuthMethodOwner(t *testing.T) {
	d := helpersTestResource().Data(nil)
	require.Nil(t, AuthMethodOwnerForCreate(d))

	state := map[string]string{"owner": "team-a"}
	d = planned(t, state, map[string]interface{}{"owner": "team-a"})
	require.Nil(t, AuthMethodOwnerForUpdate(d), "unchanged owner is not sent")

	// Removing the owner sends an empty value, which clears it on the server.
	d = planned(t, state, map[string]interface{}{})
	owner := AuthMethodOwnerForUpdate(d)
	require.NotNil(t, owner)
	require.Equal(t, "", *owner)
}

func TestPortForwarding_EitherSpelling(t *testing.T) {
	d := stored(map[string]string{"secure_access_allow_port_forwading": "true"})
	require.True(t, PortForwardingFromConfig(d))

	d = stored(map[string]string{"secure_access_allow_port_forwarding": "true"})
	require.True(t, PortForwardingFromConfig(d))
}

func TestPortForwarding_ReadKeepsConfiguredSpelling(t *testing.T) {
	// The new spelling is configured: only it gets the value, so the old one shows no diff.
	d := stored(map[string]string{"secure_access_allow_port_forwarding": "true"})
	require.NoError(t, setPortForwarding(d, true))
	require.Equal(t, false, d.Get("secure_access_allow_port_forwading"))

	// Neither is configured (e.g. import): both get the value.
	d = stored(map[string]string{})
	require.NoError(t, setPortForwarding(d, true))
	require.Equal(t, true, d.Get("secure_access_allow_port_forwarding"))
	require.Equal(t, true, d.Get("secure_access_allow_port_forwading"))
}

func TestSetScim(t *testing.T) {
	d := helpersTestResource().Data(nil)
	require.NoError(t, SetScim(d, &akeyless_api.ScimSettings{
		Enabled:        akeyless_api.PtrBool(true),
		Endpoint:       akeyless_api.PtrString("private"),
		GatewayUrl:     akeyless_api.PtrString("https://gw.example.com:8000"),
		BearerAccessId: akeyless_api.PtrString("p-bearer"),
	}))
	require.Equal(t, "true", d.Get("scim_enabled"))
	require.Equal(t, "private", d.Get("scim_endpoint"))
	require.Equal(t, "https://gw.example.com:8000", d.Get("scim_gateway_url"))
	require.Equal(t, "p-bearer", d.Get("scim_bearer_access_id"))

	require.NoError(t, SetScim(d, nil), "no SCIM settings leaves the state as is")
}

func TestGetTargetName_SkipsKeyProvisioning(t *testing.T) {
	assocs := []akeyless_api.ItemTargetAssociation{
		{TargetName: akeyless_api.PtrString("/rotation-target"), TargetType: akeyless_api.PtrString("ssh")},
		{TargetName: akeyless_api.PtrString("/push-target"), TargetType: akeyless_api.PtrString("linked"),
			Attributes: &map[string]string{"ssh_key_provisioning": "true"}},
	}
	require.Equal(t, "/rotation-target", GetTargetName(assocs))
	require.Equal(t, "ssh", GetTargetType(assocs))
}

func TestGetAkeylessPtr_NullableBool(t *testing.T) {
	var body akeyless_api.CreateSecret
	require.NotPanics(t, func() { GetAkeylessPtr(&body.AraEnabled, true) })
	require.True(t, body.AraEnabled.IsSet())
	require.Equal(t, true, *body.AraEnabled.Get())

	// false is sent too, like the **bool case.
	GetAkeylessPtr(&body.EnableAiQuorum, false)
	require.True(t, body.EnableAiQuorum.IsSet())
	require.Equal(t, false, *body.EnableAiQuorum.Get())
}
