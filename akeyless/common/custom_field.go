package common

import (
	"fmt"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// CustomFieldSchema is the schema of custom_field: extra fields stored with the item's login,
// like on a password item. otpauth=<seed> holds a TOTP seed, so the values are sensitive.
func CustomFieldSchema() *schema.Schema {
	return &schema.Schema{
		Type:             schema.TypeMap,
		Optional:         true,
		Sensitive:        true,
		Elem:             &schema.Schema{Type: schema.TypeString},
		Description:      "Additional custom fields stored with the item's login, e.g. otpauth=<TOTP seed>. On update, the fields replace all stored custom fields. If omitted, the stored fields are kept; set to {} to remove them",
		DiffSuppressFunc: suppressUnsetCustomField,
	}
}

// suppressUnsetCustomField keeps the stored fields when the config does not set custom_field, so fields added
// outside Terraform, like a TOTP seed, are not planned for removal. Computed cannot be used for this:
// items without custom fields would always show a change.
func suppressUnsetCustomField(_, _, _ string, d *schema.ResourceData) bool {
	config := d.GetRawConfig()
	return config.IsKnown() && !config.IsNull() && config.GetAttr("custom_field").IsNull()
}

// CustomFieldForCreate returns the custom fields to send on create, or nil when none are set.
func CustomFieldForCreate(d *schema.ResourceData) *map[string]string {
	fields := ExpandStringMap(d.Get("custom_field").(map[string]interface{}))
	if len(fields) == 0 {
		return nil
	}
	return &fields
}

// CustomFieldForUpdate returns the custom fields to send on update. They are always sent, because the API
// replaces the stored record: fields left out of the request are removed.
func CustomFieldForUpdate(d *schema.ResourceData) *map[string]string {
	fields := ExpandStringMap(d.Get("custom_field").(map[string]interface{}))
	return &fields
}

// SetCustomFieldFromValue stores the custom fields of a rotated secret, whose value the API returns as a generic map.
func SetCustomFieldFromValue(d *schema.ResourceData, value any) error {
	fields := map[string]string{}
	if v, ok := value.(map[string]any); ok {
		if stored, ok := v["custom_fields"].(map[string]any); ok {
			for k, f := range stored {
				fields[k] = fmt.Sprintf("%v", f)
			}
		}
	}
	return d.Set("custom_field", fields)
}
