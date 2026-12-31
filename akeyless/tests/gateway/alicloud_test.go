package gateway

import (
	"fmt"
	"testing"

	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/tests/testutils"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
)

func aliCloudTargetConfig(targetName, targetPath, description string) string {
	return fmt.Sprintf(`
		resource "akeyless_target_alicloud" "%v" {
			name          = "%v"
			access_key_id = "test-access-key-id"
			access_key    = "test-access-key"
			region        = "cn-hangzhou"
			description   = "%v"
		}
	`, targetName, targetPath, description)
}

func TestAliCloudTargetResource(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	targetName := "alicloud_target"
	targetPath := testPath(targetName)

	config := aliCloudTargetConfig(targetName, targetPath, "Test AliCloud target")

	configUpdate := fmt.Sprintf(`
		resource "akeyless_target_alicloud" "%v" {
			name              = "%v"
			access_key_id     = "test-access-key-id-2"
			access_key        = "test-access-key-2"
			region            = "cn-shanghai"
			description       = "Updated AliCloud target"
			delete_protection = "false"
			custom_field = {
				field1 = "value1"
			}
		}
	`, targetName, targetPath)

	testutils.TesTargetResource(t, providerFactories, config, configUpdate, targetPath)
}

func TestDynamicSecretAliCloud(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	targetName := "test_target_alicloud_ds"
	targetPath := testPath(targetName)
	targetConfig := aliCloudTargetConfig(targetName, targetPath, "AliCloud target for dynamic secret")

	dsName := "ds_alicloud_test"
	dsPath := testPath(dsName)

	config := targetConfig + fmt.Sprintf(`
		resource "akeyless_dynamic_secret_alicloud" "%v" {
			name                              = "%v"
			target_name                       = akeyless_target_alicloud.%v.name
			alicloud_access_mode              = "ram_user"
			alicloud_user_policies            = "System:AliyunOSSReadOnlyAccess"
			alicloud_user_groups              = "TestGroup"
			alicloud_user_programmatic_access = true
			alicloud_user_console_access      = true
			alicloud_site                     = "international"
			user_ttl                          = "30m"
			password_length                   = "16"
			description                       = "test dynamic secret"
			tags                              = ["tag1"]
			skip_dry_run                      = true
		}
	`, dsName, dsPath, targetName)

	configUpdate := targetConfig + fmt.Sprintf(`
		resource "akeyless_dynamic_secret_alicloud" "%v" {
			name                         = "%v"
			target_name                  = akeyless_target_alicloud.%v.name
			alicloud_access_mode         = "assume_role"
			alicloud_role_arns           = "acs:ram::123456789012:role/TestRole"
			alicloud_external_id         = "test-external-id"
			alicloud_set_source_identity = true
			alicloud_site                = "china"
			user_ttl                     = "60m"
			description                  = "updated test dynamic secret"
			tags                         = ["test1", "test2"]
			skip_dry_run                 = true
		}
	`, dsName, dsPath, targetName)

	resourceName := "akeyless_dynamic_secret_alicloud." + dsName
	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckItemExistsRemotely(dsPath),
					resource.TestCheckResourceAttr(resourceName, "alicloud_access_mode", "ram_user"),
					resource.TestCheckResourceAttr(resourceName, "alicloud_user_policies", "System:AliyunOSSReadOnlyAccess"),
					resource.TestCheckResourceAttr(resourceName, "alicloud_user_console_access", "true"),
					resource.TestCheckResourceAttr(resourceName, "user_ttl", "30m"),
					resource.TestCheckResourceAttr(resourceName, "password_length", "16"),
				),
			},
			{
				Config: configUpdate,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckItemExistsRemotely(dsPath),
					resource.TestCheckResourceAttr(resourceName, "alicloud_access_mode", "assume_role"),
					resource.TestCheckResourceAttr(resourceName, "alicloud_role_arns", "acs:ram::123456789012:role/TestRole"),
					resource.TestCheckResourceAttr(resourceName, "alicloud_external_id", "test-external-id"),
					resource.TestCheckResourceAttr(resourceName, "alicloud_set_source_identity", "true"),
					resource.TestCheckResourceAttr(resourceName, "alicloud_site", "china"),
				),
			},
		},
	})
}

func TestRotatedSecretAliCloudResource(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	targetName := "test_target_alicloud_rs"
	targetPath := testPath(targetName)
	targetConfig := aliCloudTargetConfig(targetName, targetPath, "AliCloud target for rotated secret")

	rsName := "test_rs_alicloud"
	rsPath := testPath(rsName)

	config := targetConfig + fmt.Sprintf(`
		resource "akeyless_rotated_secret_alicloud" "%v" {
			name                       = "%v"
			target_name                = akeyless_target_alicloud.%v.name
			rotator_type               = "access-key"
			authentication_credentials = "use-user-creds"
			access_key_id              = "test-rotated-key-id"
			access_key                 = "test-rotated-key"
			description                = "aaaa"
			tags                       = ["tag1"]
			skip_dry_run               = true
		}
	`, rsName, rsPath, targetName)

	configUpdate := targetConfig + fmt.Sprintf(`
		resource "akeyless_rotated_secret_alicloud" "%v" {
			name                       = "%v"
			target_name                = akeyless_target_alicloud.%v.name
			rotator_type               = "access-key"
			authentication_credentials = "use-user-creds"
			access_key_id              = "test-rotated-key-id-2"
			access_key                 = "test-rotated-key-2"
			auto_rotate                = "true"
			rotation_interval          = "30"
			rotation_event_in          = ["5"]
			description                = "bbbb"
			tags                       = ["tag2"]
			skip_dry_run               = true
		}
	`, rsName, rsPath, targetName)

	resourceName := "akeyless_rotated_secret_alicloud." + rsName
	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckItemExistsRemotely(rsPath),
					resource.TestCheckResourceAttr(resourceName, "rotator_type", "access-key"),
					resource.TestCheckResourceAttr(resourceName, "access_key_id", "test-rotated-key-id"),
					resource.TestCheckResourceAttr(resourceName, "description", "aaaa"),
				),
			},
			{
				Config: configUpdate,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckItemExistsRemotely(rsPath),
					resource.TestCheckResourceAttr(resourceName, "description", "bbbb"),
					resource.TestCheckResourceAttr(resourceName, "access_key_id", "test-rotated-key-id-2"),
					resource.TestCheckTypeSetElemAttr(resourceName, "rotation_event_in.*", "5"),
					resource.TestCheckResourceAttr(resourceName, "tags.#", "1"),
				),
			},
		},
	})
}
