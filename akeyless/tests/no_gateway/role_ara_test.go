package no_gateway

import (
	"fmt"
	"testing"

	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/tests/testutils"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
)

func TestRoleResourceWithAraRule(t *testing.T) {
	rolePath := testPath("test_role_resource_ara_rule")
	testutils.DeleteRole(rolePath)
	defer testutils.DeleteRole(rolePath)

	config := fmt.Sprintf(`
		resource "akeyless_role" "test_role" {
			name = "%v"
			rules {
				capability = ["allow_access"]
				path       = "%v"
				rule_type  = "ara-rule"
			}
			ara_reports_access = "all"
		}
	`, rolePath, RULE_PATH)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_role" "test_role" {
			name = "%v"
			rules {
				capability = ["allow_access"]
				path       = "/*"
				rule_type  = "ara-rule"
			}
			ara_reports_access = "scoped"
		}
	`, rolePath)

	// Same rule, only the dashboard access changes.
	configAccessOnly := fmt.Sprintf(`
		resource "akeyless_role" "test_role" {
			name = "%v"
			rules {
				capability = ["allow_access"]
				path       = "/*"
				rule_type  = "ara-rule"
			}
			ara_reports_access = "all"
		}
	`, rolePath)

	// Removing the field sends none.
	configNoAccess := fmt.Sprintf(`
		resource "akeyless_role" "test_role" {
			name = "%v"
			rules {
				capability = ["allow_access"]
				path       = "/*"
				rule_type  = "ara-rule"
			}
		}
	`, rolePath)

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckTypeSetElemNestedAttrs("akeyless_role.test_role", "rules.*", map[string]string{
						"path":         RULE_PATH,
						"rule_type":    "ara-rule",
						"capability.#": "1",
						"capability.0": "allow_access",
					}),
					resource.TestCheckResourceAttr("akeyless_role.test_role", "ara_reports_access", "all"),
				),
			},
			{
				Config: configUpdate,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckTypeSetElemNestedAttrs("akeyless_role.test_role", "rules.*", map[string]string{
						"path":      "/*",
						"rule_type": "ara-rule",
					}),
					resource.TestCheckResourceAttr("akeyless_role.test_role", "ara_reports_access", "scoped"),
				),
			},
			{
				Config: configAccessOnly,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckTypeSetElemNestedAttrs("akeyless_role.test_role", "rules.*", map[string]string{
						"path":         "/*",
						"rule_type":    "ara-rule",
						"capability.0": "allow_access",
					}),
					resource.TestCheckResourceAttr("akeyless_role.test_role", "ara_reports_access", "all"),
				),
			},
			{
				Config: configNoAccess,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("akeyless_role.test_role", "ara_reports_access", ""),
				),
			},
		},
	})
}
