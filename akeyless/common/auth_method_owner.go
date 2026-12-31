package common

import "github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

// AuthMethodOwnerSchema is the schema of an auth method's owner.
func AuthMethodOwnerSchema() *schema.Schema {
	return &schema.Schema{
		Type:        schema.TypeString,
		Optional:    true,
		Description: "Auth Method owner (free text, up to 255 characters)",
	}
}

// AuthMethodOwnerForCreate returns the owner to send on create, or nil when it is not set.
func AuthMethodOwnerForCreate(d *schema.ResourceData) *string {
	if owner := d.Get("owner").(string); owner != "" {
		return &owner
	}
	return nil
}

// AuthMethodOwnerForUpdate returns the owner to send on update, only when it changed.
// The API keeps the current owner when it is omitted and clears it on an empty value.
func AuthMethodOwnerForUpdate(d *schema.ResourceData) *string {
	if !d.HasChange("owner") {
		return nil
	}
	owner := d.Get("owner").(string)
	return &owner
}
