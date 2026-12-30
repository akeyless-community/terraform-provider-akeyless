// generated file
package akeyless

import (
	"context"
	"fmt"
	"strings"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func resourceUscSecret() *schema.Resource {
	return &schema.Resource{
		Description: "Universal Secrets Connector secret resource",
		Create:      resourceUscSecretCreate,
		Read:        resourceUscSecretRead,
		Update:      resourceUscSecretUpdate,
		Delete:      resourceUscSecretDelete,
		Importer: &schema.ResourceImporter{
			State: resourceUscSecretImport,
		},
		Schema: map[string]*schema.Schema{
			"usc_name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Name of the Universal Secrets Connector item",
			},
			"secret_name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Name for the new universal secrets",
			},
			"version_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The version id (if not specified, will retrieve the last version)",
			},
			"remote_secret_activation_date": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Activation date for the secret on the remote endpoint, in UTC format: YYYY-MM-DDTHH:MM:SSZ",
			},
			"remote_secret_expires": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Expiration time for the secret on the remote endpoint, in UTC format: YYYY-MM-DDTHH:MM:SSZ",
			},
			"value": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Sensitive:   true,
				Description: "Value of the universal secrets item, either text or base64 encoded binary",
			},
			"binary_value": {
				Type:        schema.TypeBool,
				Optional:    true,
				Description: "Use this option if the universal secrets value is a base64 encoded binary",
			},
			"namespace": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The namespace (relevant for Hashi vault target)",
			},
			"description": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Description of the universal secrets",
			},
			"tags": {
				Type:        schema.TypeSet,
				Optional:    true,
				Description: "Tags for the universal secrets",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"object_type": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Either secret or certificate (Relevant only for Azure KV targets)",
				Default:     "secret",
			},
			"pfx_password": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				Description: "Optional, the passphrase that protects the private key within the pfx certificate (Relevant only for Azure KV certificates)",
			},
			"region": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "AWS Organization scope region or GCP regional secret location. GCP creates a global secret when empty",
			},
			"aws_account_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The AWS account ID that contains the secret. Required when the connector spans multiple account IDs",
			},
			"usc_encryption_key": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Optional, The name of the remote key that used to encrypt the secret value (if empty, the default key will be used)",
			},
			"force_delete": {
				Type:        schema.TypeBool,
				Optional:    true,
				Description: "Force delete objects that are soft deleted by default (relevant only for Azure target)",
			},
			"secret_id": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The ID of the universal secrets item",
			},
		},
	}
}

func resourceUscSecretCreate(d *schema.ResourceData, m any) error {

	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	uscName := d.Get("usc_name").(string)
	secretName := d.Get("secret_name").(string)
	value := d.Get("value").(string)
	binaryValue := d.Get("binary_value").(bool)
	namespace := d.Get("namespace").(string)
	remoteSecretActivationDate := d.Get("remote_secret_activation_date").(string)
	remoteSecretExpires := d.Get("remote_secret_expires").(string)
	description := d.Get("description").(string)
	tagsSet := d.Get("tags").(*schema.Set)
	tags := common.ExpandStringList(tagsSet.List())
	objectType := d.Get("object_type").(string)
	pfxPassword := d.Get("pfx_password").(string)
	region := d.Get("region").(string)
	uscEncryptionKey := d.Get("usc_encryption_key").(string)
	awsAccountId := d.Get("aws_account_id").(string)

	body := akeyless_api.UscCreate{
		UscName:    uscName,
		SecretName: secretName,
		Value:      value,
		Token:      &token,
	}
	common.GetAkeylessPtr(&body.BinaryValue, binaryValue)
	common.GetAkeylessPtr(&body.Namespace, namespace)
	common.GetAkeylessPtr(&body.Description, description)
	common.GetAkeylessPtr(&body.Tags, tags)
	common.GetAkeylessPtr(&body.ObjectType, objectType)
	common.GetAkeylessPtr(&body.PfxPassword, pfxPassword)
	common.GetAkeylessPtr(&body.RemoteSecretActivationDate, remoteSecretActivationDate)
	common.GetAkeylessPtr(&body.RemoteSecretExpires, remoteSecretExpires)
	common.GetAkeylessPtr(&body.Region, region)
	common.GetAkeylessPtr(&body.UscEncryptionKey, uscEncryptionKey)
	common.GetAkeylessPtr(&body.AwsAccountId, awsAccountId)

	out, resp, err := client.UscCreate(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't create usc secret", resp, err)
	}

	err = d.Set("secret_id", out.GetSecretId())
	if err != nil {
		return err
	}

	d.SetId(buildUscSecretId(uscName, secretName))

	return nil
}

func resourceUscSecretRead(d *schema.ResourceData, m any) error {

	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()

	uscName, secretName, err := extractUscNameAndSecretNameFromId(d.Id())
	if err != nil {
		return err
	}

	targetType, err := getItemTargetType(d, m)
	if err != nil {
		return err
	}

	secretId := getSecretIdByTargetType(d, targetType)

	versionId := d.Get("version_id").(string)
	namespace := d.Get("namespace").(string)
	region := d.Get("region").(string)
	awsAccountId := d.Get("aws_account_id").(string)

	body := akeyless_api.UscGet{
		UscName:  uscName,
		SecretId: secretId,
		Token:    &token,
	}
	common.GetAkeylessPtr(&body.VersionId, versionId)
	common.GetAkeylessPtr(&body.Namespace, namespace)
	common.GetAkeylessPtr(&body.Region, region)
	common.GetAkeylessPtr(&body.AwsAccountId, awsAccountId)

	rOut, resp, err := client.UscGet(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleReadError(d, "can't get usc secret", resp, err)
	}

	if rOut.BinaryValue != nil {
		err := d.Set("binary_value", *rOut.BinaryValue)
		if err != nil {
			return err
		}
	}
	if rOut.Metadata != nil && d.Get("description").(string) != "" {
		err := d.Set("description", fmt.Sprintf("%v", rOut.Metadata))
		if err != nil {
			return err
		}
	}
	if rOut.Value != nil {
		value := *rOut.Value

		// value should be decoded, unless it provided as binary (encoded).
		// hashi vault target always expects encoded data.
		if !rOut.GetBinaryValue() && targetType != common.TargetTypeVault {
			decoded, err := common.Base64Decode(*rOut.Value)
			if err != nil {
				return err
			}
			value = decoded
		}

		err := d.Set("value", value)
		if err != nil {
			return err
		}
	}

	// Read activation/expiration from USC get response when present.
	if rOut.ActivationDate != nil {
		if err := d.Set("remote_secret_activation_date", rOut.ActivationDate.UTC().Format("2006-01-02T15:04:05Z")); err != nil {
			return err
		}
	}
	if rOut.Expiration != nil {
		if err := d.Set("remote_secret_expires", rOut.Expiration.UTC().Format("2006-01-02T15:04:05Z")); err != nil {
			return err
		}
	}

	d.SetId(buildUscSecretId(uscName, secretName))

	return nil
}

func resourceUscSecretUpdate(d *schema.ResourceData, m any) error {

	err := validateUscSecretUpdateParams(d)
	if err != nil {
		return fmt.Errorf("can't update: %v", err)
	}

	secretId, err := getSecretId(d, m)
	if err != nil {
		return err
	}

	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	uscName := d.Get("usc_name").(string)
	secretName := d.Get("secret_name").(string)
	value := d.Get("value").(string)
	binaryValue := d.Get("binary_value").(bool)
	namespace := d.Get("namespace").(string)
	remoteSecretActivationDate := d.Get("remote_secret_activation_date").(string)
	remoteSecretExpires := d.Get("remote_secret_expires").(string)
	description := d.Get("description").(string)
	tagsSet := d.Get("tags").(*schema.Set)
	tags := common.ExpandStringList(tagsSet.List())
	pfxPassword := d.Get("pfx_password").(string)
	uscEncryptionKey := d.Get("usc_encryption_key").(string)
	region := d.Get("region").(string)
	awsAccountId := d.Get("aws_account_id").(string)

	body := akeyless_api.UscUpdate{
		UscName:  uscName,
		SecretId: secretId,
		Value:    value,
		Token:    &token,
	}
	common.GetAkeylessPtr(&body.BinaryValue, binaryValue)
	common.GetAkeylessPtr(&body.Namespace, namespace)
	common.GetAkeylessPtr(&body.Description, description)
	common.GetAkeylessPtr(&body.Tags, tags)
	common.GetAkeylessPtr(&body.PfxPassword, pfxPassword)
	common.GetAkeylessPtr(&body.RemoteSecretActivationDate, remoteSecretActivationDate)
	common.GetAkeylessPtr(&body.RemoteSecretExpires, remoteSecretExpires)
	common.GetAkeylessPtr(&body.UscEncryptionKey, uscEncryptionKey)
	common.GetAkeylessPtr(&body.Region, region)
	common.GetAkeylessPtr(&body.AwsAccountId, awsAccountId)

	_, resp, err := client.UscUpdate(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't update usc secret", resp, err)
	}

	d.SetId(buildUscSecretId(uscName, secretName))

	return nil
}

func resourceUscSecretDelete(d *schema.ResourceData, m any) error {

	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	uscName, _, err := extractUscNameAndSecretNameFromId(d.Id())
	if err != nil {
		return err
	}

	secretId, err := getSecretId(d, m)
	if err != nil {
		return err
	}

	forceDelete := d.Get("force_delete").(bool)
	region := d.Get("region").(string)
	awsAccountId := d.Get("aws_account_id").(string)

	deleteItem := akeyless_api.UscDelete{
		Token:    &token,
		UscName:  uscName,
		SecretId: secretId,
	}
	common.GetAkeylessPtr(&deleteItem.ForceDelete, forceDelete)
	common.GetAkeylessPtr(&deleteItem.Region, region)
	common.GetAkeylessPtr(&deleteItem.AwsAccountId, awsAccountId)

	ctx := context.Background()
	_, _, err = client.UscDelete(ctx).Body(deleteItem).Execute()
	if err != nil {
		return err
	}

	return nil
}

func resourceUscSecretImport(d *schema.ResourceData, m any) ([]*schema.ResourceData, error) {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	importId, awsAccountId, region := splitUscSecretImportId(d.Id())
	uscName, secretName, err := extractUscNameAndSecretNameFromId(importId)
	if err != nil {
		return nil, err
	}
	d.SetId(importId)

	targetType, err := getItemTargetType(d, m)
	if err != nil {
		return nil, err
	}
	if targetType == common.TargetTypeGcp {
		return nil, fmt.Errorf("usc secret import is not supported for gcp target")
	}

	body := akeyless_api.UscGet{
		UscName:  uscName,
		SecretId: secretName,
		Token:    &token,
	}
	common.GetAkeylessPtr(&body.AwsAccountId, awsAccountId)
	common.GetAkeylessPtr(&body.Region, region)

	ctx := context.Background()
	rOut, _, err := client.UscGet(ctx).Body(body).Execute()
	if err != nil {
		return nil, fmt.Errorf("usc secret not found: %w", err)
	}

	err = d.Set("aws_account_id", awsAccountId)
	if err != nil {
		return nil, err
	}
	err = d.Set("region", region)
	if err != nil {
		return nil, err
	}
	err = d.Set("usc_name", uscName)
	if err != nil {
		return nil, err
	}
	err = d.Set("secret_name", secretName)
	if err != nil {
		return nil, err
	}
	err = d.Set("secret_id", rOut.GetId())
	if err != nil {
		return nil, err
	}

	if rOut.BinaryValue != nil {
		err := d.Set("binary_value", *rOut.BinaryValue)
		if err != nil {
			return nil, err
		}
	}
	if rOut.Value != nil {
		value := *rOut.Value

		// value should be decoded, unless it provided as binary (encoded).
		// hashi vault target always expects encoded data.
		if !rOut.GetBinaryValue() && targetType != common.TargetTypeVault {
			decoded, err := common.Base64Decode(*rOut.Value)
			if err != nil {
				return nil, err
			}
			value = decoded
		}

		err := d.Set("value", value)
		if err != nil {
			return nil, err
		}
	}

	return []*schema.ResourceData{d}, nil
}

func getSecretId(d *schema.ResourceData, m any) (string, error) {

	targetType, err := getItemTargetType(d, m)
	if err != nil {
		return "", err
	}

	secretId := getSecretIdByTargetType(d, targetType)
	return secretId, nil
}

func getItemTargetType(d *schema.ResourceData, m any) (string, error) {

	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()

	uscName, _, err := extractUscNameAndSecretNameFromId(d.Id())
	if err != nil {
		return "", err
	}

	describeItemBody := akeyless_api.DescribeItem{
		Name:  uscName,
		Token: &token,
	}
	itemOut, resp, err := client.DescribeItem(ctx).Body(describeItemBody).Execute()
	if err != nil {
		return "", common.HandleReadError(d, "can't get usc details", resp, err)
	}

	targetType := common.GetTargetType(itemOut.ItemTargetsAssoc)
	if targetType == "" {
		return "", fmt.Errorf("usc %s has no associated targets", uscName)
	}

	return targetType, nil
}

const uscSecretDelimiter string = "__"

func buildUscSecretId(uscName, secretName string) string {
	return strings.Join([]string{uscName, secretName}, uscSecretDelimiter)
}

// splitUscSecretImportId splits the import ID of a secret in an AWS Organization,
// uscName__secretName__awsAccountId__region, into the resource ID, the account and the region.
// Any other ID is returned as is.
func splitUscSecretImportId(id string) (string, string, string) {
	fields := strings.Split(id, uscSecretDelimiter)
	if len(fields) != 4 {
		return id, "", ""
	}
	return buildUscSecretId(fields[0], fields[1]), fields[2], fields[3]
}

func extractUscNameAndSecretNameFromId(id string) (string, string, error) {
	fields := strings.Split(id, uscSecretDelimiter)
	if len(fields) != 2 {
		return "", "", fmt.Errorf("invalid id format: %s. expected format 'uscName__secretName'", id)
	}
	return fields[0], fields[1], nil
}

func getSecretIdByTargetType(d *schema.ResourceData, targetType string) string {

	switch targetType {
	case common.TargetTypeGcp:
		return d.Get("secret_id").(string)
	default:
		return d.Get("secret_name").(string)
	}
}

func validateUscSecretUpdateParams(d *schema.ResourceData) error {
	paramsMustNotUpdate := []string{
		"usc_name",
		"secret_name",
		"namespace",
		"region",
		"aws_account_id",
	}
	return common.GetErrorOnUpdateParam(d, paramsMustNotUpdate)
}
