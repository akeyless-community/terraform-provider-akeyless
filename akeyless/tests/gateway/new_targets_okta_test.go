package gateway

import (
	"fmt"
	"testing"

	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/tests/testutils"
)

func TestCustomLLMTargetResource(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	targetName := "custom_llm_target"
	targetPath := testPath(targetName)

	config := fmt.Sprintf(`
		resource "akeyless_target_custom_llm" "%v" {
			name           = "%v"
			custom_llm_url = "https://llm.example.com/v1"
			api_key        = "sk-test123"
			description    = "Test Custom LLM target"
			max_versions   = "5"
			lock_on_read   = "true"
			lock_ttl       = "30"
		}
	`, targetName, targetPath)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_target_custom_llm" "%v" {
			name           = "%v"
			custom_llm_url = "https://llm2.example.com/v1"
			api_key        = "sk-test456"
			description    = "Updated Custom LLM target"
			max_versions   = "6"
			lock_on_read   = "false"
		}
	`, targetName, targetPath)

	testutils.TesTargetResource(t, providerFactories, config, configUpdate, targetPath)
}

func TestGenericACMETargetResource(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	targetName := "generic_acme_target"
	targetPath := testPath(targetName)

	config := fmt.Sprintf(`
		resource "akeyless_target_generic_acme" "%v" {
			name           = "%v"
			acme_url       = "https://acme-staging-v02.api.letsencrypt.org/directory"
			email          = "test@example.com"
			acme_challenge = "http"
			description    = "Test Generic ACME target"
		}
	`, targetName, targetPath)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_target_generic_acme" "%v" {
			name           = "%v"
			acme_url       = "https://acme-staging-v02.api.letsencrypt.org/directory"
			email          = "test2@example.com"
			acme_challenge = "http"
			description    = "Updated Generic ACME target"
		}
	`, targetName, targetPath)

	testutils.TesTargetResource(t, providerFactories, config, configUpdate, targetPath)
}

func TestRotatedSecretOktaResource(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	targetName := "test-target-okta-rs"
	targetPath := testPath(targetName)
	rsName := "test-rs-okta"
	rsPath := testPath(rsName)

	target := fmt.Sprintf(`
		resource "akeyless_target_okta" "okta_target" {
			name      = "%v"
			url       = "https://example.okta.com"
			api_token = "okta-token"
		}
	`, targetPath)

	config := target + fmt.Sprintf(`
		resource "akeyless_rotated_secret_okta" "%v" {
			name             = "%v"
			target_name      = akeyless_target_okta.okta_target.name
			rotator_type     = "password"
			rotated_username = "user1@example.com"
			rotated_password = "Passw0rd!1"
			description      = "aaaa"
			tags             = ["t1", "t2"]
			skip_dry_run     = true
		}
	`, rsName, rsPath)

	configUpdate := target + fmt.Sprintf(`
		resource "akeyless_rotated_secret_okta" "%v" {
			name             = "%v"
			target_name      = akeyless_target_okta.okta_target.name
			rotator_type     = "password"
			rotated_username = "user1@example.com"
			rotated_password = "Passw0rd!2"
			description      = "bbbb"
			tags             = ["t1", "t3"]
			skip_dry_run     = true
		}
	`, rsName, rsPath)

	testutils.TestItemResource(t, providerFactories, rsPath, config, configUpdate)
}
