package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"testing"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/tests/testutils"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/stretchr/testify/require"
)

const GcpKey1 string = `{
  "type": "service_account",
  "project_id": "test",
  "private_key_id": "test",
  "private_key": "dGVzdA==",
  "client_email": "test@test.com",
  "client_id": "test",
  "auth_uri": "https://accounts.google.com/o/oauth2/auth",
  "token_uri": "https://oauth2.googleapis.com/token",
  "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
  "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/test.com",
  "universe_domain": "googleapis.com"
}`

var (
	HashiVaultUrl   string = testutils.DockerVaultAddr
	HashiVaultToken string = testutils.VaultToken
)

func TestUscResourceHashi(t *testing.T) {
	testutils.SkipIfNoGateway(t)
	testutils.SkipIfNoVault(t)

	targetName := "test-target-hashi"
	targetPath := testPath(targetName)
	targetDetailsType := "hashi_target_details"

	expect := map[string]any{
		"vault_url":        HashiVaultUrl,
		"vault_token":      HashiVaultToken,
		"vault_namespaces": "",
	}

	testutils.CreateTargetByType(t, targetPath, targetDetailsType, expect)
	defer testutils.DeleteTarget(t, targetPath)

	uscName := "test-usc-hashi"
	uscPath := testPath(uscName)

	config := fmt.Sprintf(`
		resource "akeyless_usc" "%v" {
			name 				= "%v"
			target_to_associate = "%v"
			description 		= "aaaa"
		}
	`, uscName, uscPath, targetPath)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_usc" "%v" {
			name 				= "%v"
			target_to_associate = "%v"
			description 		= "bbbb"
		}
	`, uscName, uscPath, targetPath)

	testutils.TestItemResource(t, providerFactories, uscPath, config, configUpdate)
}

func TestUscSecretResourceHashi(t *testing.T) {
	testutils.SkipIfNoGateway(t)
	testutils.SkipIfNoVault(t)

	targetName := "test-target-hashi"
	targetPath := testPath(targetName)
	targetDetailsType := "hashi_target_details"

	expect := map[string]any{
		"vault_url":        HashiVaultUrl,
		"vault_token":      HashiVaultToken,
		"vault_namespaces": "",
	}

	testutils.CreateTargetByType(t, targetPath, targetDetailsType, expect)
	defer testutils.DeleteTarget(t, targetPath)

	uscName := "test-usc-hashi"
	uscPath := testPath(uscName)

	secretName := "secret/test-"
	remoteSecretActivationDate1 := "2026-01-01T00:00:00Z"
	remoteSecretExpires1 := "2026-12-30T00:00:00Z"
	remoteSecretActivationDate2 := "2026-01-02T00:00:00Z"
	remoteSecretExpires2 := "2026-12-31T00:00:00Z"

	value1 := map[string]string{"key1": "value1"}
	marshalled1, err := json.Marshal(value1)
	require.NoError(t, err)
	val1 := common.Base64Encode(string(marshalled1))

	value2 := map[string]string{"key2": "value2"}
	marshalled2, err := json.Marshal(value2)
	require.NoError(t, err)
	val2 := common.Base64Encode(string(marshalled2))

	config := fmt.Sprintf(`
	resource "akeyless_usc" "%v" {
		name                = "%v"
		target_to_associate = "%v"
	}

	resource "akeyless_usc_secret" "%v" {
		usc_name 		= "%v"
		secret_name 	= "%v"
		value 			= "%v"
		remote_secret_activation_date = "%v"
		remote_secret_expires         = "%v"
		description 	= "aaaa"
		tags			= ["tag1", "tag2"]
		depends_on      = [akeyless_usc.%v]
	}
`, uscName, uscPath, targetPath, uscName, uscPath, secretName, val1, remoteSecretActivationDate1, remoteSecretExpires1, uscName)

	configUpdate := fmt.Sprintf(`
	resource "akeyless_usc" "%v" {
		name                = "%v"
		target_to_associate = "%v"
	}

	resource "akeyless_usc_secret" "%v" {
		usc_name 		= "%v"
		secret_name 	= "%v"
		value 			= "%v"
		remote_secret_activation_date = "%v"
		remote_secret_expires         = "%v"
		description 	= "bbbb"
		tags			= ["tag1", "tag3"]
		depends_on      = [akeyless_usc.%v]
	}
`, uscName, uscPath, targetPath, uscName, uscPath, secretName, val2, remoteSecretActivationDate2, remoteSecretExpires2, uscName)

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("akeyless_usc_secret."+uscName, "secret_id"),
					resource.TestCheckResourceAttr("akeyless_usc_secret."+uscName, "value", val1),
					resource.TestCheckResourceAttr("akeyless_usc_secret."+uscName, "remote_secret_activation_date", remoteSecretActivationDate1),
					resource.TestCheckResourceAttr("akeyless_usc_secret."+uscName, "remote_secret_expires", remoteSecretExpires1),
				),
			},
			{
				Config: configUpdate,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttrSet("akeyless_usc_secret."+uscName, "secret_id"),
					resource.TestCheckResourceAttr("akeyless_usc_secret."+uscName, "value", val2),
					resource.TestCheckResourceAttr("akeyless_usc_secret."+uscName, "remote_secret_activation_date", remoteSecretActivationDate2),
					resource.TestCheckResourceAttr("akeyless_usc_secret."+uscName, "remote_secret_expires", remoteSecretExpires2),
				),
			},
		},
	})
}

type uscOptions struct {
	azureKvName  string
	k8sNamespace string
}

func createUsc(t *testing.T, uscName, targetName string, opts uscOptions) {
	client, token, err := testutils.GetClient()
	require.NoError(t, err)

	body := akeyless_api.CreateUSC{
		Name:  uscName,
		Token: &token,
	}
	common.GetAkeylessPtr(&body.TargetToAssociate, targetName)
	common.GetAkeylessPtr(&body.AzureKvName, opts.azureKvName)
	common.GetAkeylessPtr(&body.K8sNamespace, opts.k8sNamespace)

	_, _, err = client.CreateUSC(context.Background()).Body(body).Execute()
	if err != nil {
		fmt.Println("failed to create usc for test:", err)
	} else {
		fmt.Println("created:", uscName)
	}
}

func TestUscResourceGcpScopeValidation(t *testing.T) {
	testutils.SkipIfNoGateway(t)
	testutils.SkipIfNoVault(t)

	targetPath := testPath("test-target-hashi-gcp-scope")
	testutils.CreateTargetByType(t, targetPath, "hashi_target_details", map[string]any{
		"vault_url":        HashiVaultUrl,
		"vault_token":      HashiVaultToken,
		"vault_namespaces": "",
	})
	defer testutils.DeleteTarget(t, targetPath)

	config := fmt.Sprintf(`
		resource "akeyless_usc" "gcp_scope" {
			name                = "%v"
			target_to_associate = "%v"
			gcp_scope           = "folder"
			gcp_organization_id = "123456"
		}
	`, testPath("test-usc-gcp-scope"), targetPath)

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config:      config,
				ExpectError: regexp.MustCompile("gcp_folder_id is required when gcp_scope is folder"),
			},
		},
	})
}

func TestUscResourceGcpScopeRead(t *testing.T) {
	t.Skip("skipping: requires real GCP credentials and an organization scope; verified manually")
	testutils.SkipIfNoGateway(t)

	targetPath := testPath("test-target-gcp-usc-scope")
	testutils.CreateTargetByType(t, targetPath, "gcp_target_details", map[string]any{
		"gcp_service_account_key": common.Base64Encode(GcpKey1),
	})
	defer testutils.DeleteTarget(t, targetPath)

	uscName := "gcp_scope"
	uscPath := testPath("test-usc-gcp-scope-read")
	config := fmt.Sprintf(`
		resource "akeyless_usc" "%[1]s" {
			name                = "%[2]s"
			target_to_associate = "%[3]s"
			gcp_sm_regions      = "us-east1,us-west1"
			gcp_scope           = "folder"
			gcp_folder_id       = "123456"
			gcp_organization_id = "987654"
		}
	`, uscName, uscPath, targetPath)

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("akeyless_usc."+uscName, "gcp_sm_regions", "us-east1,us-west1"),
					resource.TestCheckResourceAttr("akeyless_usc."+uscName, "gcp_scope", "folder"),
					resource.TestCheckResourceAttr("akeyless_usc."+uscName, "gcp_folder_id", "123456"),
					resource.TestCheckResourceAttr("akeyless_usc."+uscName, "gcp_organization_id", "987654"),
				),
			},
			{
				ResourceName:      "akeyless_usc." + uscName,
				ImportState:       true,
				ImportStateVerify: true,
			},
		},
	})
}

func TestUscResourceAwsOrganizationValidation(t *testing.T) {
	testutils.SkipIfNoGateway(t)
	testutils.SkipIfNoVault(t)

	targetPath := testPath("test-target-hashi-aws-org")
	testutils.CreateTargetByType(t, targetPath, "hashi_target_details", map[string]any{
		"vault_url":        HashiVaultUrl,
		"vault_token":      HashiVaultToken,
		"vault_namespaces": "",
	})
	defer testutils.DeleteTarget(t, targetPath)

	config := fmt.Sprintf(`
		resource "akeyless_usc" "aws_org" {
			name                = "%v"
			target_to_associate = "%v"
			aws_organization_id = "o-abcdefghij"
		}
	`, testPath("test-usc-aws-org"), targetPath)

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config:      config,
				ExpectError: regexp.MustCompile("aws_organization_id is supported only for AWS targets"),
			},
		},
	})
}

func TestUscSecretResourceAwsOrganization(t *testing.T) {
	t.Skip("skipping: requires an AWS target in an AWS Organization management account and a member account; verified manually")
	testutils.SkipIfNoGateway(t)

	targetPath := testPath("test-target-aws-usc-org")
	uscName := "aws_org"
	uscPath := testPath("test-usc-aws-org-secret")
	awsOrganizationId := "o-abcdefghij"
	awsAccountId := "123456789012"
	region := "us-east-2"

	config := fmt.Sprintf(`
		resource "akeyless_usc" "%[1]s" {
			name                = "%[2]s"
			target_to_associate = "%[3]s"
			aws_organization_id = "%[4]s"
		}

		resource "akeyless_usc_secret" "%[1]s" {
			usc_name       = akeyless_usc.%[1]s.name
			secret_name    = "test-usc-aws-org-secret"
			value          = "value1"
			aws_account_id = "%[5]s"
			region         = "%[6]s"
		}
	`, uscName, uscPath, targetPath, awsOrganizationId, awsAccountId, region)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_usc" "%[1]s" {
			name                = "%[2]s"
			target_to_associate = "%[3]s"
			aws_organization_id = "%[4]s"
		}

		resource "akeyless_usc_secret" "%[1]s" {
			usc_name       = akeyless_usc.%[1]s.name
			secret_name    = "test-usc-aws-org-secret"
			value          = "value2"
			aws_account_id = "%[5]s"
			region         = "%[6]s"
		}
	`, uscName, uscPath, targetPath, awsOrganizationId, awsAccountId, region)

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("akeyless_usc."+uscName, "aws_organization_id", awsOrganizationId),
					resource.TestCheckResourceAttrSet("akeyless_usc_secret."+uscName, "secret_id"),
					resource.TestCheckResourceAttr("akeyless_usc_secret."+uscName, "value", "value1"),
				),
			},
			{
				Config: configUpdate,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("akeyless_usc_secret."+uscName, "value", "value2"),
					resource.TestCheckResourceAttr("akeyless_usc_secret."+uscName, "aws_account_id", awsAccountId),
					resource.TestCheckResourceAttr("akeyless_usc_secret."+uscName, "region", region),
				),
			},
		},
	})
}
