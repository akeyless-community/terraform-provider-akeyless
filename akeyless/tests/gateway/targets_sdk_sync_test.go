package gateway

import (
	"fmt"
	"os"
	"testing"

	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/tests/testutils"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
)

func TestTargetDbOracleStandbyResource(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	targetName := "db_oracle_standby_target"
	targetPath := testPath(targetName)

	config := fmt.Sprintf(`
		resource "akeyless_target_db" "%v" {
			name                    = "%v"
			db_type                 = "oracle"
			user_name               = "user1"
			pwd                     = "pwd1"
			host                    = "host1"
			port                    = "1521"
			oracle_service_name     = "db1"
			oracle_standby_host     = "standby1"
			oracle_standby_port     = "1522"
			oracle_standby_service  = "db1standby"
			oracle_failover_timeout = 5
		}
	`, targetName, targetPath)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_target_db" "%v" {
			name                = "%v"
			db_type             = "oracle"
			user_name           = "user1"
			pwd                 = "pwd1"
			host                = "host1"
			port                = "1521"
			oracle_service_name = "db1"
			oracle_standby_host = "standby2"
		}
	`, targetName, targetPath)

	configRemove := fmt.Sprintf(`
		resource "akeyless_target_db" "%v" {
			name                = "%v"
			db_type             = "oracle"
			user_name           = "user1"
			pwd                 = "pwd1"
			host                = "host1"
			port                = "1521"
			oracle_service_name = "db1"
		}
	`, targetName, targetPath)

	resourceName := "akeyless_target_db." + targetName
	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		CheckDestroy:      testutils.CheckTargetDestroyed,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckTargetExistsRemotely(targetPath),
					resource.TestCheckResourceAttr(resourceName, "oracle_standby_host", "standby1"),
					resource.TestCheckResourceAttr(resourceName, "oracle_standby_port", "1522"),
					resource.TestCheckResourceAttr(resourceName, "oracle_standby_service", "db1standby"),
					resource.TestCheckResourceAttr(resourceName, "oracle_failover_timeout", "5"),
				),
			},
			{
				Config: configUpdate,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckTargetExistsRemotely(targetPath),
					resource.TestCheckResourceAttr(resourceName, "oracle_standby_host", "standby2"),
					resource.TestCheckResourceAttr(resourceName, "oracle_standby_port", ""),
					resource.TestCheckResourceAttr(resourceName, "oracle_standby_service", ""),
				),
			},
			{
				Config: configRemove,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckTargetExistsRemotely(targetPath),
					resource.TestCheckResourceAttr(resourceName, "oracle_standby_host", ""),
				),
			},
		},
	})
}

func TestTargetLdapUsernameResource(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	targetName := "ldap_username_target"
	targetPath := testPath(targetName)

	config := fmt.Sprintf(`
		resource "akeyless_target_ldap" "%v" {
			name             = "%v"
			ldap_url         = "ldap://ldap.example.com"
			bind_dn          = "cn=admin,dc=example,dc=com"
			bind_dn_password = "password"
			username         = "admin1"
		}
	`, targetName, targetPath)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_target_ldap" "%v" {
			name             = "%v"
			ldap_url         = "ldap://ldap.example.com"
			bind_dn          = "cn=admin,dc=example,dc=com"
			bind_dn_password = "password"
			username         = "EXAMPLE\\admin2"
		}
	`, targetName, targetPath)

	resourceName := "akeyless_target_ldap." + targetName
	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		CheckDestroy:      testutils.CheckTargetDestroyed,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckTargetExistsRemotely(targetPath),
					resource.TestCheckResourceAttr(resourceName, "username", "admin1"),
				),
			},
			{
				Config: configUpdate,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckTargetExistsRemotely(targetPath),
					resource.TestCheckResourceAttr(resourceName, "username", `EXAMPLE\admin2`),
				),
			},
		},
	})
}

func TestTargetLetsEncryptDnsPropagationResource(t *testing.T) {
	// TODO: enable once ACME target delete handles the DNS challenge. With acme-challenge=dns the server
	// links the target to its DNS credentials target, and delete without force-deletion fails with 403,
	// so terraform destroy fails. This is an existing delete bug, not related to the DNS propagation fields.
	t.Skip("skipping: ACME target with dns challenge cannot be destroyed yet (existing delete bug)")
	testutils.SkipIfNoGateway(t)

	dnsTargetPath := createAcmeDnsTarget(t, "lets_encrypt_dns_prop_creds")
	targetName := "lets_encrypt_dns_prop_target"
	targetPath := testPath(targetName)

	config := fmt.Sprintf(`
		resource "akeyless_target_lets_encrypt" "%v" {
			name                 = "%v"
			email                = "test@example.com"
			dns_target_creds     = "%v"
			hosted_zone          = "Z1234567890"
			lets_encrypt_url     = "staging"
			timeout              = "5m"
			acme_challenge       = "dns"
			dns_propagation_wait = "30s"
			dns_resolvers        = ["8.8.8.8:53", "1.1.1.1:53"]
			dns_timeout          = "10s"
		}
	`, targetName, targetPath, dnsTargetPath)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_target_lets_encrypt" "%v" {
			name              = "%v"
			email             = "test@example.com"
			dns_target_creds  = "%v"
			hosted_zone       = "Z1234567890"
			lets_encrypt_url  = "staging"
			timeout           = "5m"
			acme_challenge    = "dns"
			dns_skip_precheck = true
		}
	`, targetName, targetPath, dnsTargetPath)

	testAcmeDnsPropagation(t, "akeyless_target_lets_encrypt."+targetName, targetPath, config, configUpdate)
}

func TestTargetGoogleTrustDnsPropagationResource(t *testing.T) {
	eabKeyId := os.Getenv("AKEYLESS_EAB_KEY_ID")
	eabHmacKey := os.Getenv("AKEYLESS_EAB_HMAC_KEY")
	if eabKeyId == "" || eabHmacKey == "" {
		t.Skip("skipping: AKEYLESS_EAB_KEY_ID and AKEYLESS_EAB_HMAC_KEY must be set for Google Trust target tests")
	}
	testutils.SkipIfNoGateway(t)

	dnsTargetPath := createAcmeDnsTarget(t, "google_trust_dns_prop_creds")
	targetName := "google_trust_dns_prop_target"
	targetPath := testPath(targetName)

	config := fmt.Sprintf(`
		resource "akeyless_target_google_trust" "%v" {
			name                 = "%v"
			email                = "test@example.com"
			eab_key_id           = "%v"
			eab_hmac_key         = "%v"
			dns_target_creds     = "%v"
			hosted_zone          = "Z1234567890"
			google_trust_url     = "staging"
			timeout              = "5m"
			dns_propagation_wait = "30s"
			dns_resolvers        = ["8.8.8.8:53", "1.1.1.1:53"]
			dns_timeout          = "10s"
		}
	`, targetName, targetPath, eabKeyId, eabHmacKey, dnsTargetPath)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_target_google_trust" "%v" {
			name              = "%v"
			email             = "test@example.com"
			eab_key_id        = "%v"
			eab_hmac_key      = "%v"
			dns_target_creds  = "%v"
			hosted_zone       = "Z1234567890"
			google_trust_url  = "staging"
			timeout           = "5m"
			dns_skip_precheck = true
		}
	`, targetName, targetPath, eabKeyId, eabHmacKey, dnsTargetPath)

	testAcmeDnsPropagation(t, "akeyless_target_google_trust."+targetName, targetPath, config, configUpdate)
}

func TestTargetDigiCertDnsPropagationResource(t *testing.T) {
	eabKeyId := os.Getenv("AKEYLESS_DIGICERT_EAB_KEY_ID")
	eabHmacKey := os.Getenv("AKEYLESS_DIGICERT_EAB_HMAC_KEY")
	if eabKeyId == "" || eabHmacKey == "" {
		t.Skip("skipping: AKEYLESS_DIGICERT_EAB_KEY_ID and AKEYLESS_DIGICERT_EAB_HMAC_KEY must be set for DigiCert target tests")
	}
	testutils.SkipIfNoGateway(t)

	dnsTargetPath := createAcmeDnsTarget(t, "digicert_dns_prop_creds")
	targetName := "digicert_dns_prop_target"
	targetPath := testPath(targetName)

	config := fmt.Sprintf(`
		resource "akeyless_target_digicert" "%v" {
			name                 = "%v"
			email                = "test@example.com"
			digicert_url         = "us-demo"
			dns_target_creds     = "%v"
			hosted_zone          = "Z1234567890"
			eab_hmac_key         = "%v"
			eab_key_id           = "%v"
			dns_propagation_wait = "30s"
			dns_resolvers        = ["8.8.8.8:53", "1.1.1.1:53"]
			dns_timeout          = "10s"
		}
	`, targetName, targetPath, dnsTargetPath, eabHmacKey, eabKeyId)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_target_digicert" "%v" {
			name              = "%v"
			email             = "test@example.com"
			digicert_url      = "us-demo"
			dns_target_creds  = "%v"
			hosted_zone       = "Z1234567890"
			eab_hmac_key      = "%v"
			eab_key_id        = "%v"
			dns_skip_precheck = true
		}
	`, targetName, targetPath, dnsTargetPath, eabHmacKey, eabKeyId)

	testAcmeDnsPropagation(t, "akeyless_target_digicert."+targetName, targetPath, config, configUpdate)
}

// createAcmeDnsTarget creates the AWS target that the ACME targets use for DNS credentials.
func createAcmeDnsTarget(t *testing.T, name string) string {
	dnsTargetPath := testPath(name)
	expect := map[string]any{
		"access_key_id": "test",
		"access_key":    "test",
		"region":        "us-east-1",
	}
	testutils.CreateTargetByType(t, dnsTargetPath, "aws_target_details", expect)
	t.Cleanup(func() {
		testutils.DeleteTarget(t, dnsTargetPath)
	})
	return dnsTargetPath
}

// testAcmeDnsPropagation checks that the DNS-01 propagation settings are saved on create and cleared on update.
func testAcmeDnsPropagation(t *testing.T, resourceName, targetPath, config, configUpdate string) {
	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		CheckDestroy:      testutils.CheckTargetDestroyed,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckTargetExistsRemotely(targetPath),
					resource.TestCheckResourceAttr(resourceName, "dns_propagation_wait", "30s"),
					resource.TestCheckResourceAttr(resourceName, "dns_resolvers.#", "2"),
					resource.TestCheckResourceAttr(resourceName, "dns_resolvers.0", "8.8.8.8:53"),
					resource.TestCheckResourceAttr(resourceName, "dns_resolvers.1", "1.1.1.1:53"),
					resource.TestCheckResourceAttr(resourceName, "dns_timeout", "10s"),
					resource.TestCheckNoResourceAttr(resourceName, "dns_skip_precheck"),
				),
			},
			{
				Config: configUpdate,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckTargetExistsRemotely(targetPath),
					resource.TestCheckResourceAttr(resourceName, "dns_skip_precheck", "true"),
					resource.TestCheckResourceAttr(resourceName, "dns_resolvers.#", "0"),
					resource.TestCheckResourceAttr(resourceName, "dns_propagation_wait", ""),
					resource.TestCheckResourceAttr(resourceName, "dns_timeout", ""),
				),
			},
		},
	})
}
