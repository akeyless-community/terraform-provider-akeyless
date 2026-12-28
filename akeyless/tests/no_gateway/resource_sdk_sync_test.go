package no_gateway

import (
	"context"
	"fmt"
	"regexp"
	"testing"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/tests/testutils"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"github.com/stretchr/testify/require"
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

// TestAuthMethodSamlScim checks that a trailing slash in the gateway URL shows no change, that omitted SCIM fields
// keep their stored values, and that the public endpoint clears the gateway URL.
func TestAuthMethodSamlScim(t *testing.T) {
	name := "test_auth_method_saml_scim"
	path := testPath(name)
	bearerPath := testPath(name + "_bearer")
	testutils.DeleteAuthMethod(path, "saml")
	testutils.DeleteAuthMethod(bearerPath, "api_key")
	res := "akeyless_auth_method_saml." + name

	config := func(scim string) string {
		return fmt.Sprintf(`
			resource "akeyless_auth_method_api_key" "bearer" {
				name = "%v"
			}
			resource "akeyless_auth_method_saml" "%v" {
				name              = "%v"
				unique_identifier = "email"
				idp_metadata_url  = "https://dev-1111.okta.com/app/abc12345/sso/saml/metadata"
				# the server refuses to delete an API key that is still the SCIM bearer
				depends_on        = [akeyless_auth_method_api_key.bearer]
				%v
			}
		`, bearerPath, name, path, scim)
	}

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		CheckDestroy:      testutils.CheckAuthMethodDestroyed,
		Steps: []resource.TestStep{
			{
				Config: config(`
					scim_enabled          = "true"
					scim_endpoint         = "private"
					scim_gateway_url      = "https://gateway.example.com:8000/"
					scim_bearer_access_id = akeyless_auth_method_api_key.bearer.access_id
				`),
				Check: resource.TestCheckResourceAttr(res, "scim_endpoint", "private"),
			},
			{
				Config: config(""),
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(res, "scim_gateway_url", "https://gateway.example.com:8000"),
					resource.TestCheckResourceAttrPair(res, "scim_bearer_access_id", "akeyless_auth_method_api_key.bearer", "access_id"),
				),
			},
			{Config: config(`scim_endpoint = "public"`)},
			{
				Config: config(`scim_endpoint = "public"`),
				Check:  resource.TestCheckResourceAttr(res, "scim_gateway_url", ""),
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
			{
				// The field is changed outside of Terraform: read sees it and plan sets it back.
				PreConfig:          func() { updateWebTargetCustomField(t, path, map[string]string{"team": "red"}) },
				Config:             config("green"),
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
			{
				Config: config("green"),
				Check:  resource.TestMatchResourceAttr(details, "value.web_target_details", regexp.MustCompile(`"custom_fields":\{"team":"green"\}`)),
			},
			{
				ResourceName:      "akeyless_target_web." + name,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

// TestTargetWebCustomFieldNotManaged checks that custom fields added outside of Terraform, like a TOTP seed,
// are kept when the config does not set custom_field, and that {} removes them.
func TestTargetWebCustomFieldNotManaged(t *testing.T) {
	name := "web_custom_field_outside"
	path := testPath(name)
	testutils.DeleteTarget(t, path)
	resourceName := "akeyless_target_web." + name

	config := func(description, extra string) string {
		return fmt.Sprintf(`
			resource "akeyless_target_web" "%v" {
				name        = "%v"
				url         = "https://example.com"
				description = "%v"
				%v
			}
		`, name, path, description, extra)
	}

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{Config: config("one", "")},
			{
				PreConfig: func() { updateWebTargetCustomField(t, path, map[string]string{"team": "red"}) },
				Config:    config("one", ""),
				PlanOnly:  true,
			},
			{
				// An update of another field keeps them.
				Config: config("two", ""),
				Check: func(*terraform.State) error {
					if fields := webTargetCustomField(t, path); fields["team"] != "red" {
						return fmt.Errorf("custom fields were not kept: %v", fields)
					}
					return nil
				},
			},
			{
				Config: config("two", "custom_field = {}"),
				Check:  resource.TestCheckNoResourceAttr(resourceName, "custom_field.team"),
			},
			{
				PreConfig: func() { require.Empty(t, webTargetCustomField(t, path)) },
				Config:    config("two", ""),
				PlanOnly:  true,
			},
		},
	})
}

func webTargetCustomField(t *testing.T, path string) map[string]string {
	client, token := testutils.PrepareClient(t)

	out, resp, err := client.TargetGetDetails(context.Background()).Body(akeyless_api.TargetGetDetails{Name: path, Token: &token}).Execute()
	if err != nil {
		t.Fatal(common.HandleError("can't get web target for test", resp, err))
	}
	return out.Value.WebTargetDetails.GetCustomFields()
}

func updateWebTargetCustomField(t *testing.T, path string, fields map[string]string) {
	client, token := testutils.PrepareClient(t)

	body := akeyless_api.TargetUpdateWeb{Name: path, Token: &token, CustomField: &fields}
	body.Url = akeyless_api.PtrString("https://example.com")
	_, resp, err := client.TargetUpdateWeb(context.Background()).Body(body).Execute()
	if err != nil {
		t.Fatal(common.HandleError("can't update web target for test", resp, err))
	}
}
