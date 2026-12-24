package common

import "github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"

// KeepWhenUnset is a DiffSuppressFunc for a field that was added to an existing resource. When the config
// does not set the field, the value stored on the server is kept instead of being planned for removal.
func KeepWhenUnset(field string) schema.SchemaDiffSuppressFunc {
	return func(_, _, _ string, d *schema.ResourceData) bool {
		config := d.GetRawConfig()
		return config.IsKnown() && !config.IsNull() && config.GetAttr(field).IsNull()
	}
}

// KeepDurationWhenUnset is KeepWhenUnset for a duration, which the API can return in another form: 120s and 2m0s.
func KeepDurationWhenUnset(field string) schema.SchemaDiffSuppressFunc {
	keep := KeepWhenUnset(field)
	return func(k, old, new string, d *schema.ResourceData) bool {
		return keep(k, old, new, d) || DiffSuppressDuration(k, old, new, d)
	}
}

// SetFromSecretValue stores a map of texts that the API returns inside the value of a rotated secret.
func SetFromSecretValue(d *schema.ResourceData, field string, value any, name string) error {
	fields := map[string]string{}
	if v, ok := value.(map[string]any); ok {
		if m, ok := v[name].(map[string]any); ok {
			for k, text := range m {
				if s, ok := text.(string); ok {
					fields[k] = s
				}
			}
		}
	}
	return d.Set(field, fields)
}

// Translate returns the value that the user writes for a value that the server stores under another name.
func Translate(value string, names map[string]string) string {
	if name, ok := names[value]; ok {
		return name
	}
	return value
}

// ListChanges returns what was added to and removed from a list, for an API that updates it by its changes.
func ListChanges(d *schema.ResourceData, field string) (added, removed []string) {
	before, after := d.GetChange(field)
	old, current := before.(*schema.Set), after.(*schema.Set)
	return ExpandStringList(current.Difference(old).List()), ExpandStringList(old.Difference(current).List())
}
