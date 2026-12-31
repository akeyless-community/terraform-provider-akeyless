package no_gateway

import (
	"fmt"
	"strings"
	"testing"

	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/tests/testutils"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
)

func TestItemsDataSource(t *testing.T) {

	secretName := "test_items_ds_secret"
	secretPath := testPath(secretName)

	testutils.DeleteItemIfExists(t, secretPath)

	secret := &testutils.TestSecret{
		SecretName: secretPath,
		Value:      "test-value",
	}
	testutils.CreateSecret(t, secret)
	defer testutils.DeleteItemIfExists(t, secretPath)

	folderPath := "terraform-tests"

	config := fmt.Sprintf(`
		data "akeyless_items" "test" {
			path = "%v"
		}
	`, folderPath)

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					checkItemsDataSourceNotEmpty(folderPath),
				),
			},
		},
	})
}

func checkItemsDataSourceNotEmpty(path string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources["data.akeyless_items.test"]
		if !ok {
			return fmt.Errorf("data source akeyless_items.test not found")
		}

		itemsCount := rs.Primary.Attributes["items.#"]
		if itemsCount == "" || itemsCount == "0" {
			return fmt.Errorf("expected items to be non-empty for path %v", path)
		}

		name := rs.Primary.Attributes["items.0.name"]
		if name == "" {
			return fmt.Errorf("expected first item to have a name")
		}

		itemType := rs.Primary.Attributes["items.0.type"]
		if itemType == "" {
			return fmt.Errorf("expected first item to have a type")
		}

		return nil
	}
}

func TestItemsDataSourceAiConnectorOnly(t *testing.T) {

	secretName := "test_items_ds_ai_connector_only_secret"
	secretPath := testPath(secretName)

	testutils.DeleteItemIfExists(t, secretPath)

	secret := &testutils.TestSecret{
		SecretName: secretPath,
		Value:      "test-value",
	}
	testutils.CreateSecret(t, secret)
	defer testutils.DeleteItemIfExists(t, secretPath)

	folderPath := "terraform-tests"

	config := fmt.Sprintf(`
		data "akeyless_items" "test" {
			path              = "%v"
			ai_connector_only = true
		}
	`, folderPath)

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					resource.TestCheckResourceAttr("data.akeyless_items.test", "ai_connector_only", "true"),
					checkItemsDataSourceNotContains(secretPath),
				),
			},
		},
	})
}

func checkItemsDataSourceNotContains(itemPath string) resource.TestCheckFunc {
	return func(s *terraform.State) error {
		rs, ok := s.RootModule().Resources["data.akeyless_items.test"]
		if !ok {
			return fmt.Errorf("data source akeyless_items.test not found")
		}

		for key, value := range rs.Primary.Attributes {
			if strings.HasSuffix(key, ".name") && strings.TrimPrefix(value, "/") == strings.TrimPrefix(itemPath, "/") {
				return fmt.Errorf("expected static secret %v to be filtered out by ai_connector_only", itemPath)
			}
		}

		return nil
	}
}
