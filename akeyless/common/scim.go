package common

import (
	"strconv"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// ScimParams holds the SCIM fields to send on create or update.
type ScimParams struct {
	Enabled, Endpoint, GatewayUrl, BearerAccessId *string
}

// GetScimParams reads the SCIM fields from the configuration. The API keeps the stored value of an empty field.
func GetScimParams(d *schema.ResourceData) ScimParams {
	var p ScimParams
	GetAkeylessPtr(&p.Enabled, d.Get("scim_enabled").(string))
	GetAkeylessPtr(&p.Endpoint, d.Get("scim_endpoint").(string))
	GetAkeylessPtr(&p.GatewayUrl, d.Get("scim_gateway_url").(string))
	GetAkeylessPtr(&p.BearerAccessId, d.Get("scim_bearer_access_id").(string))
	return p
}

// SetScim stores the SCIM settings returned by the API.
func SetScim(d *schema.ResourceData, scim *akeyless_api.ScimSettings) error {
	if scim == nil {
		return nil
	}
	values := map[string]string{
		"scim_enabled":          strconv.FormatBool(scim.GetEnabled()),
		"scim_endpoint":         scim.GetEndpoint(),
		"scim_gateway_url":      scim.GetGatewayUrl(),
		"scim_bearer_access_id": scim.GetBearerAccessId(),
	}
	for k, v := range values {
		if err := d.Set(k, v); err != nil {
			return err
		}
	}
	return nil
}
