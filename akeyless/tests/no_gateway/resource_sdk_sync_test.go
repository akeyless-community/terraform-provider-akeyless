package no_gateway

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/tests/testutils"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
)

// TestAuthMethodOwner sets, changes and clears the owner of an auth method.
func TestAuthMethodOwner(t *testing.T) {
	name := "test_auth_method_owner"
	path := testPath(name)
	testutils.DeleteAuthMethod(path, "api_key")
	res := "akeyless_auth_method_api_key." + name

	config := func(owner string) string {
		return fmt.Sprintf(`
			resource "akeyless_auth_method_api_key" "%v" {
				name = "%v"
				%v
			}
		`, name, path, owner)
	}

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		CheckDestroy:      testutils.CheckAuthMethodDestroyed,
		Steps: []resource.TestStep{
			{
				Config: config(`owner = "team-a"`),
				Check:  resource.TestCheckResourceAttr(res, "owner", "team-a"),
			},
			{
				Config: config(`owner = "team-b"`),
				Check:  resource.TestCheckResourceAttr(res, "owner", "team-b"),
			},
			{
				// Removing owner from the config clears it on the server.
				Config: config(""),
				Check:  resource.TestCheckResourceAttr(res, "owner", ""),
			},
		},
	})
}

// TestAuthMethodOidcScim enables SCIM provisioning on an OIDC auth method, then turns it off.
func TestAuthMethodOidcScim(t *testing.T) {
	name := "test_auth_method_oidc_scim"
	path := testPath(name)
	bearerPath := testPath(name + "_bearer")
	testutils.DeleteAuthMethod(path, "oidc")
	testutils.DeleteAuthMethod(bearerPath, "api_key")
	res := "akeyless_auth_method_oidc." + name

	config := func(enabled string) string {
		return fmt.Sprintf(`
			resource "akeyless_auth_method_api_key" "bearer" {
				name = "%v"
			}
			resource "akeyless_auth_method_oidc" "%v" {
				name                  = "%v"
				unique_identifier     = "email"
				client_secret         = "test-client-secret"
				issuer                = "https://dev-9yl2unqy.us.auth0.com/"
				client_id             = "trst-ci"
				scim_enabled          = "%v"
				scim_endpoint         = "public"
				scim_bearer_access_id = akeyless_auth_method_api_key.bearer.access_id
			}
		`, bearerPath, name, path, enabled)
	}

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		CheckDestroy:      testutils.CheckAuthMethodDestroyed,
		Steps: []resource.TestStep{
			{
				Config: config("true"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(res, "scim_enabled", "true"),
					resource.TestCheckResourceAttr(res, "scim_endpoint", "public"),
					resource.TestCheckResourceAttrPair(res, "scim_bearer_access_id", "akeyless_auth_method_api_key.bearer", "access_id"),
				),
			},
			{
				Config: config("false"),
				Check:  resource.TestCheckResourceAttr(res, "scim_enabled", "false"),
			},
		},
	})
}

// TestTargetWebCustomField stores custom fields on a web target and reads them back
// through the target details data source.
func TestTargetWebCustomField(t *testing.T) {
	name := "web_custom_field"
	path := testPath(name)
	testutils.DeleteTarget(t, path)

	config := func(value string) string {
		return fmt.Sprintf(`
			resource "akeyless_target_web" "%v" {
				name         = "%v"
				url          = "https://example.com"
				custom_field = { team = "%v" }
			}
			data "akeyless_target_details" "%v" {
				name       = akeyless_target_web.%v.name
				depends_on = [akeyless_target_web.%v]
			}
		`, name, path, value, name, name, name)
	}
	details := "data.akeyless_target_details." + name

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: config("blue"),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("akeyless_target_web."+name, "custom_field.team", "blue"),
					resource.TestMatchResourceAttr(details, "value.web_target_details", regexp.MustCompile(`"custom_fields":\{"team":"blue"\}`)),
				),
			},
			{
				Config: config("green"),
				Check:  resource.TestMatchResourceAttr(details, "value.web_target_details", regexp.MustCompile(`"custom_fields":\{"team":"green"\}`)),
			},
		},
	})
}
