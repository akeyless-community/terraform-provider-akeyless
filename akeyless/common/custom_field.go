package common

import "github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

// CustomFieldSchema is the schema of custom_field: extra fields stored with the item's login,
// like on a password item. otpauth=<seed> holds a TOTP seed, so the values are sensitive.
// The API does not return them, so Terraform keeps the configured values.
func CustomFieldSchema() *schema.Schema {
	return &schema.Schema{
		Type:        schema.TypeMap,
		Optional:    true,
		Sensitive:   true,
		Elem:        &schema.Schema{Type: schema.TypeString},
		Description: "Additional custom fields stored with the item's login, e.g. otpauth=<TOTP seed>. On update, the fields replace all stored custom fields",
	}
}

// CustomFieldForCreate returns the custom fields to send on create, or nil when none are set.
func CustomFieldForCreate(d *schema.ResourceData) *map[string]string {
	fields := ExpandStringMap(d.Get("custom_field").(map[string]interface{}))
	if len(fields) == 0 {
		return nil
	}
	return &fields
}

// CustomFieldForUpdate returns the custom fields to send on update, only when they changed.
// The API replaces all stored custom fields, so an empty map clears them.
func CustomFieldForUpdate(d *schema.ResourceData) *map[string]string {
	if !d.HasChange("custom_field") {
		return nil
	}
	fields := ExpandStringMap(d.Get("custom_field").(map[string]interface{}))
	return &fields
}
