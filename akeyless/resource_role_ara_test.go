package akeyless

import (
	"reflect"
	"testing"
)

func TestConvertAraCapabilities(t *testing.T) {
	got := convertAraCapabilities([]string{"ara_allow_access", "future_cap"})
	want := []string{"allow_access", "future_cap"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("convertAraCapabilities() = %v, want %v", got, want)
	}
}

func TestIsValidRuleTypeAcceptsAraRule(t *testing.T) {
	if !isValidRuleType("ara-rule") {
		t.Fatal(`isValidRuleType("ara-rule") = false, want true`)
	}
}
