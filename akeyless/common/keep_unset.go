package common

import (
	"encoding/base64"
	"strconv"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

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

// SetTextFromSecretValue stores a text that the API returns inside the value of a rotated secret.
func SetTextFromSecretValue(d *schema.ResourceData, field string, value any, name string) error {
	if v, ok := value.(map[string]any); ok {
		if text, ok := v[name].(string); ok {
			return d.Set(field, text)
		}
	}
	return nil
}

// Applies tells whether a field that only matters when another field has some value should be sent. A field
// that the config sets is always sent, so the server can refuse it. One that is only kept from the state is not.
func Applies(d *schema.ResourceData, field, other, value string) bool {
	config := d.GetRawConfig()
	if config.IsKnown() && !config.IsNull() && !config.GetAttr(field).IsNull() {
		return true
	}
	return d.Get(other).(string) == value
}

// ConfiguredBool returns a bool and whether the config sets it, so that false is not taken for unset.
func ConfiguredBool(d *schema.ResourceData, field string) (value, set bool) {
	config := d.GetRawConfig()
	if !config.IsKnown() || config.IsNull() {
		return false, false
	}
	v := config.GetAttr(field)
	if !v.IsKnown() || v.IsNull() {
		return false, false
	}
	return v.True(), true
}

// NumberText returns a number that the API takes as text. Zero means that it is not set.
func NumberText(n int64) string {
	if n == 0 {
		return ""
	}
	return strconv.FormatInt(n, 10)
}

// DurationText returns a duration that the API takes as text and returns in nanoseconds. Zero means that it is not set.
func DurationText(nanoseconds int64) string {
	if nanoseconds == 0 {
		return ""
	}
	return ConvertNanoSecondsIntoDurationString(nanoseconds)
}

// ItemCustomFields returns the custom fields of an item as a map.
func ItemCustomFields(details []akeyless_api.ItemCustomFieldsDetails) map[string]string {
	fields := map[string]string{}
	for _, f := range details {
		if f.Name != nil && f.Value != nil {
			fields[*f.Name] = *f.Value
		}
	}
	return fields
}

// RotateOnUnlock returns the setting of an item, which is in another field while a rotation is pending.
func RotateOnUnlock(info akeyless_api.ItemGeneralInfo) string {
	value := info.RotateOnUnlock
	if value == nil {
		value = info.PendingRotateOnUnlock
	}
	if value == nil {
		return ""
	}
	return strconv.FormatBool(*value)
}

// Base64ForState returns the base64 of a text that is sent as base64 and returned decoded. The current value is
// kept when it means the same.
func Base64ForState(current, text string) string {
	if decoded, err := base64.StdEncoding.DecodeString(current); err == nil && string(decoded) == text {
		return current
	}
	return base64.StdEncoding.EncodeToString([]byte(text))
}
