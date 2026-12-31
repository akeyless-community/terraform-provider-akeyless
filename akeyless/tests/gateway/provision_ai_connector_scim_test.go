package gateway

import (
	"context"
	"fmt"
	"strings"
	"testing"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/tests/testutils"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func TestRotatedSecretProvisionResource(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	sshDetails := map[string]any{
		"host":     "ssh.example.com",
		"port":     "22",
		"username": "admin",
		"password": "DummyPass123",
	}

	rotationTargetPath := testPath("test-target-ssh-rotation")
	testutils.CreateTargetByType(t, rotationTargetPath, "ssh_target_details", sshDetails)
	t.Cleanup(func() {
		testutils.DeleteTarget(t, rotationTargetPath)
	})

	provisionTargetPath := testPath("test-target-ssh-provision")
	testutils.CreateTargetByType(t, provisionTargetPath, "ssh_target_details", sshDetails)
	t.Cleanup(func() {
		testutils.DeleteTarget(t, provisionTargetPath)
	})

	provisionTarget2Path := testPath("test-target-ssh-provision2")
	testutils.CreateTargetByType(t, provisionTarget2Path, "ssh_target_details", sshDetails)
	t.Cleanup(func() {
		testutils.DeleteTarget(t, provisionTarget2Path)
	})

	// The rotated secret is created outside Terraform: akeyless_rotated_secret_ssh
	// reads target_name from every target association, provisioning ones included.
	rsPath := testPath("test-rs-ssh-provision")
	createSshKeyRotatedSecret(t, rsPath, rotationTargetPath)
	t.Cleanup(func() {
		testutils.DeleteItemIfExists(t, rsPath)
	})

	resName := "test_rs_provision"
	resourceName := "akeyless_rotated_secret_provision." + resName

	config := fmt.Sprintf(`
		resource "akeyless_rotated_secret_provision" "%v" {
			name 					= "%v"
			target_name 			= "%v"
			public_key_remote_path 	= "/home/admin/.ssh/authorized_keys"
		}
	`, resName, rsPath, provisionTargetPath)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_rotated_secret_provision" "%v" {
			name 					= "%v"
			target_name 			= "%v"
			public_key_remote_path 	= "/home/admin/.ssh/authorized_keys2"
			provision_on_rotation 	= false
		}
	`, resName, rsPath, provisionTargetPath)

	configRetarget := fmt.Sprintf(`
		resource "akeyless_rotated_secret_provision" "%v" {
			name 					= "%v"
			target_name 			= "%v"
			public_key_remote_path 	= "/home/admin/.ssh/authorized_keys2"
			provision_on_rotation 	= false
		}
	`, resName, rsPath, provisionTarget2Path)

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		CheckDestroy:      checkRotatedSecretProvisionDestroyed(rsPath, provisionTarget2Path),
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					checkRotatedSecretProvisionExists(rsPath, provisionTargetPath),
					resource.TestCheckResourceAttr(resourceName, "public_key_remote_path", "/home/admin/.ssh/authorized_keys"),
					resource.TestCheckResourceAttrSet(resourceName, "association_id"),
				),
			},
			{
				// The server defaults are known after the first refresh.
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(resourceName, "provision_keys", "public-key"),
					resource.TestCheckResourceAttr(resourceName, "provision_on_rotation", "true"),
				),
			},
			{
				Config: configUpdate,
				Check: resource.ComposeTestCheckFunc(
					checkRotatedSecretProvisionExists(rsPath, provisionTargetPath),
					resource.TestCheckResourceAttr(resourceName, "public_key_remote_path", "/home/admin/.ssh/authorized_keys2"),
					resource.TestCheckResourceAttr(resourceName, "provision_on_rotation", "false"),
				),
			},
			{
				Config: configRetarget,
				Check: resource.ComposeTestCheckFunc(
					checkRotatedSecretProvisionExists(rsPath, provisionTarget2Path),
					checkRotatedSecretProvisionDestroyed(rsPath, provisionTargetPath),
					resource.TestCheckResourceAttr(resourceName, "public_key_remote_path", "/home/admin/.ssh/authorized_keys2"),
				),
			},
			{
				ResourceName:      resourceName,
				ImportState:       true,
				ImportStateId:     rsPath + ":" + provisionTarget2Path,
				ImportStateVerify: true,
			},
			{
				// The association is deleted outside of Terraform: read drops it and plan re-creates it.
				PreConfig: func() {
					deleteRotatedSecretProvision(t, rsPath, provisionTarget2Path)
				},
				Config:             configRetarget,
				PlanOnly:           true,
				ExpectNonEmptyPlan: true,
			},
		},
	})
}

func TestRotatedSecretSshWithProvisionResource(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	sshDetails := map[string]any{
		"host":     "ssh.example.com",
		"port":     "22",
		"username": "admin",
		"password": "DummyPass123",
	}

	rotationTargetPath := testPath("test-target-ssh-rotation-tf")
	testutils.CreateTargetByType(t, rotationTargetPath, "ssh_target_details", sshDetails)
	t.Cleanup(func() {
		testutils.DeleteTarget(t, rotationTargetPath)
	})

	provisionTargetPath := testPath("test-target-ssh-provision-tf")
	testutils.CreateTargetByType(t, provisionTargetPath, "ssh_target_details", sshDetails)
	t.Cleanup(func() {
		testutils.DeleteTarget(t, provisionTargetPath)
	})

	rsName := "test_rs_ssh_with_provision"
	rsPath := testPath("test-rs-ssh-with-provision")
	t.Cleanup(func() {
		testutils.DeleteItemIfExists(t, rsPath)
	})

	config := fmt.Sprintf(`
		resource "akeyless_rotated_secret_ssh" "%v" {
			name 						= "%v"
			target_name 				= "%v"
			rotator_type 				= "key"
			rotated_username 			= "admin"
			authentication_credentials 	= "use-target-creds"
		}
		resource "akeyless_rotated_secret_provision" "%v" {
			name 					= akeyless_rotated_secret_ssh.%v.name
			target_name 			= "%v"
			public_key_remote_path 	= "/home/admin/.ssh/authorized_keys"
		}
	`, rsName, rsPath, rotationTargetPath, rsName, rsName, provisionTargetPath)

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		CheckDestroy:      checkRotatedSecretProvisionDestroyed(rsPath, provisionTargetPath),
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					checkRotatedSecretProvisionExists(rsPath, provisionTargetPath),
					resource.TestCheckResourceAttr("akeyless_rotated_secret_ssh."+rsName, "target_name", rotationTargetPath),
				),
			},
		},
	})
}

func TestScimStatusDataSource(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	amName := "test_scim_status_oidc"
	amPath := testPath("auth_method_oidc_scim_status")
	testutils.DeleteAuthMethod(amPath, "oidc")

	config := fmt.Sprintf(`
		resource "akeyless_auth_method_oidc" "%v" {
			name 				= "%v"
			unique_identifier 	= "email"
			client_secret 		= "test-client-secret"
			issuer 				= "https://dev-9yl2unqy.us.auth0.com/"
			client_id 			= "trst-ci"
		}
		data "akeyless_scim_status" "%v" {
			name = akeyless_auth_method_oidc.%v.name
		}
	`, amName, amPath, amName, amName)

	dataName := "data.akeyless_scim_status." + amName

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr(dataName, "id", amPath),
					resource.TestCheckResourceAttr(dataName, "enabled", "false"),
					resource.TestCheckResourceAttr(dataName, "connected", "false"),
					resource.TestCheckResourceAttr(dataName, "active_identities", "0"),
				),
			},
		},
	})
}

func createSshKeyRotatedSecret(t *testing.T, rsPath, targetPath string) {
	client, token := testutils.PrepareClient(t)

	body := akeyless_api.RotatedSecretCreateSsh{
		Name:        rsPath,
		TargetName:  targetPath,
		RotatorType: "key",
		Token:       &token,
	}
	common.GetAkeylessPtr(&body.AuthenticationCredentials, "use-target-creds")
	common.GetAkeylessPtr(&body.RotatedUsername, "admin")

	_, resp, err := client.RotatedSecretCreateSsh(context.Background()).Body(body).Execute()
	if err != nil {
		t.Fatal(common.HandleError("can't create ssh rotated secret for test", resp, err))
	}
}

func describeRotatedSecretProvision(rsPath, targetPath string) (bool, error) {
	client, token, err := testutils.GetClient()
	if err != nil {
		return false, err
	}

	body := akeyless_api.DescribeItem{
		Name:  rsPath,
		Token: &token,
	}
	item, resp, err := client.DescribeItem(context.Background()).Body(body).Execute()
	if err != nil {
		if resp != nil && resp.StatusCode == 404 {
			return false, nil
		}
		return false, common.HandleError("can't describe rotated secret", resp, err)
	}

	want := common.EnsureLeadingSlash(targetPath)
	for _, assoc := range item.ItemTargetsAssoc {
		if assoc.Attributes == nil || (*assoc.Attributes)["ssh_key_provisioning"] != "true" {
			continue
		}
		if assoc.TargetName != nil && common.EnsureLeadingSlash(*assoc.TargetName) == want {
			return true, nil
		}
	}
	return false, nil
}

func checkRotatedSecretProvisionExists(rsPath, targetPath string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		found, err := describeRotatedSecretProvision(rsPath, targetPath)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("provisioning association %v:%v not found", rsPath, targetPath)
		}
		return nil
	}
}

func checkRotatedSecretProvisionDestroyed(rsPath, targetPath string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		found, err := describeRotatedSecretProvision(rsPath, targetPath)
		if err != nil {
			// The rotated secret itself was deleted.
			if strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "ItemNotFound") {
				return nil
			}
			return err
		}
		if found {
			return fmt.Errorf("provisioning association %v:%v still exists", rsPath, targetPath)
		}
		return nil
	}
}

func deleteRotatedSecretProvision(t *testing.T, rsPath, targetPath string) {
	client, token := testutils.PrepareClient(t)

	body := akeyless_api.RotatedSecretProvisionDelete{
		Name:       rsPath,
		TargetName: targetPath,
		Token:      &token,
	}
	_, resp, err := client.RotatedSecretProvisionDelete(context.Background()).Body(body).Execute()
	if err != nil {
		t.Fatal(common.HandleError("can't delete provisioning association", resp, err))
	}
}
