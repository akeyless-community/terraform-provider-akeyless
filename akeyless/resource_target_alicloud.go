package akeyless

import (
	"context"
	"fmt"
	"strconv"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func resourceAliCloudTarget() *schema.Resource {
	return &schema.Resource{
		Description: "AliCloud Target resource",
		Create:      resourceAliCloudTargetCreate,
		Read:        resourceAliCloudTargetRead,
		Update:      resourceAliCloudTargetUpdate,
		Delete:      resourceAliCloudTargetDelete,
		Importer: &schema.ResourceImporter{
			State: resourceAliCloudTargetImport,
		},
		Schema: map[string]*schema.Schema{
			"custom_field": common.CustomFieldSchema(),
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Target name",
				ForceNew:    true,
			},
			"access_key_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "AliCloud RAM access key ID",
			},
			"access_key": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				Description: "AliCloud RAM access key secret",
			},
			"session_token": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				Description: "Required only for temporary security credentials retrieved using STS",
			},
			"region": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "AliCloud region. Selects the regional STS endpoint. If empty, the global STS endpoint is used",
			},
			"use_gw_cloud_identity": {
				Type:        schema.TypeBool,
				Optional:    true,
				Description: "Use the Gateway cloud identity",
			},
			"generate_external_id": {
				Type:        schema.TypeBool,
				Optional:    true,
				Description: "A unique auto-generated value used in your AliCloud account when configuring the RAM role trust policy to securely delegate access to Akeyless. Relevant only when using GW cloud ID",
			},
			"role_arn": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "AliCloud RAM role ARN that the Gateway will assume in your AliCloud account (acs:ram::<account-id>:role/<role-name>), relevant only when using external ID",
			},
			"key": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "The name of a key that used to encrypt the target secret value (if empty, the account default protectionKey key will be used)",
			},
			"description": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Description of the object",
			},
			"max_versions": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Set the maximum number of versions, limited by the account settings defaults.",
			},
			"lock_on_read": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Lock this secret after each successful value read",
			},
			"lock_ttl": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Lock TTL in minutes",
			},
			"rotate_on_unlock": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Rotate this secret after it is unlocked",
			},
			"delete_protection": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "false",
				Description: "Protection from accidental deletion of this object [true/false]",
			},
			"keep_prev_version": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Whether to keep previous version [true/false]. If not set, use default according to account settings",
			},
		},
	}
}

func resourceAliCloudTargetCreate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)
	accessKeyId := d.Get("access_key_id").(string)
	accessKey := d.Get("access_key").(string)
	sessionToken := d.Get("session_token").(string)
	region := d.Get("region").(string)
	useGwCloudIdentity := d.Get("use_gw_cloud_identity").(bool)
	generateExternalId := d.Get("generate_external_id").(bool)
	roleArn := d.Get("role_arn").(string)
	key := d.Get("key").(string)
	description := d.Get("description").(string)
	maxVersions := d.Get("max_versions").(string)
	lockOnRead := d.Get("lock_on_read").(string)
	lockTtl := d.Get("lock_ttl").(string)
	rotateOnUnlock := d.Get("rotate_on_unlock").(string)
	deleteProtection := d.Get("delete_protection").(string)

	body := akeyless_api.TargetCreateAliCloud{
		Name:  name,
		Token: &token,
	}
	common.GetAkeylessPtr(&body.AccessKeyId, accessKeyId)
	common.GetAkeylessPtr(&body.AccessKey, accessKey)
	common.GetAkeylessPtr(&body.SessionToken, sessionToken)
	common.GetAkeylessPtr(&body.Region, region)
	common.GetAkeylessPtr(&body.UseGwCloudIdentity, useGwCloudIdentity)
	common.GetAkeylessPtr(&body.GenerateExternalId, generateExternalId)
	common.GetAkeylessPtr(&body.RoleArn, roleArn)
	common.GetAkeylessPtr(&body.Key, key)
	common.GetAkeylessPtr(&body.Description, description)
	common.GetAkeylessPtr(&body.MaxVersions, maxVersions)
	common.GetAkeylessPtr(&body.LockOnRead, lockOnRead)
	common.GetAkeylessPtr(&body.LockTtl, lockTtl)
	common.GetAkeylessPtr(&body.RotateOnUnlock, rotateOnUnlock)
	common.GetAkeylessPtr(&body.DeleteProtection, deleteProtection)

	body.CustomField = common.CustomFieldForCreate(d)
	_, resp, err := client.TargetCreateAliCloud(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't create Target", resp, err)
	}

	d.SetId(name)

	return nil
}

func resourceAliCloudTargetRead(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	path := d.Id()

	body := akeyless_api.TargetGetDetails{
		Name:  path,
		Token: &token,
	}

	rOut, res, err := client.TargetGetDetails(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleReadError(d, "can't get target details", res, err)
	}
	if rOut.Value == nil || rOut.Target == nil {
		return fmt.Errorf("can't get target details")
	}

	if rOut.Value.AlicloudTargetDetails != nil {
		details := rOut.Value.AlicloudTargetDetails
		if details.AccessKeyId != nil {
			err = d.Set("access_key_id", *details.AccessKeyId)
			if err != nil {
				return err
			}
		}
		if details.AccessKey != nil {
			err = d.Set("access_key", *details.AccessKey)
			if err != nil {
				return err
			}
		}
		if details.SessionToken != nil {
			err = d.Set("session_token", *details.SessionToken)
			if err != nil {
				return err
			}
		}
		if details.Region != nil {
			err = d.Set("region", *details.Region)
			if err != nil {
				return err
			}
		}
		if details.UseGwCloudIdentity != nil {
			err = d.Set("use_gw_cloud_identity", *details.UseGwCloudIdentity)
			if err != nil {
				return err
			}
		}
		if details.GwCloudIdentityExternalIdOpt != nil {
			if details.GwCloudIdentityExternalIdOpt.IsEnabled != nil {
				err = d.Set("generate_external_id", *details.GwCloudIdentityExternalIdOpt.IsEnabled)
				if err != nil {
					return err
				}
			}
			if details.GwCloudIdentityExternalIdOpt.RoleArn != nil {
				err = d.Set("role_arn", *details.GwCloudIdentityExternalIdOpt.RoleArn)
				if err != nil {
					return err
				}
			}
		}
		if err = d.Set("custom_field", details.GetCustomFields()); err != nil {
			return err
		}
	}

	if rOut.Target.ProtectionKeyName != nil {
		err = d.Set("key", *rOut.Target.ProtectionKeyName)
		if err != nil {
			return err
		}
	}
	if rOut.Target.Comment != nil {
		err = d.Set("description", *rOut.Target.Comment)
		if err != nil {
			return err
		}
	}
	if rOut.Target.DeleteProtection != nil {
		err = d.Set("delete_protection", strconv.FormatBool(*rOut.Target.DeleteProtection))
		if err != nil {
			return err
		}
	}
	if err = common.SetTargetGeneralAttributes(d, rOut.Target.Attributes); err != nil {
		return err
	}

	d.SetId(path)

	return nil
}

func resourceAliCloudTargetUpdate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)
	accessKeyId := d.Get("access_key_id").(string)
	accessKey := d.Get("access_key").(string)
	sessionToken := d.Get("session_token").(string)
	region := d.Get("region").(string)
	useGwCloudIdentity := d.Get("use_gw_cloud_identity").(bool)
	generateExternalId := d.Get("generate_external_id").(bool)
	roleArn := d.Get("role_arn").(string)
	key := d.Get("key").(string)
	description := d.Get("description").(string)
	maxVersions := d.Get("max_versions").(string)
	lockOnRead := d.Get("lock_on_read").(string)
	lockTtl := d.Get("lock_ttl").(string)
	rotateOnUnlock := d.Get("rotate_on_unlock").(string)
	deleteProtection := d.Get("delete_protection").(string)
	keepPrevVersion := d.Get("keep_prev_version").(string)

	body := akeyless_api.TargetUpdateAliCloud{
		Name:  name,
		Token: &token,
	}
	common.GetAkeylessPtr(&body.AccessKeyId, accessKeyId)
	common.GetAkeylessPtr(&body.AccessKey, accessKey)
	common.GetAkeylessPtr(&body.SessionToken, sessionToken)
	common.GetAkeylessPtr(&body.Region, region)
	common.GetAkeylessPtr(&body.UseGwCloudIdentity, useGwCloudIdentity)
	common.GetAkeylessPtr(&body.GenerateExternalId, generateExternalId)
	common.GetAkeylessPtr(&body.RoleArn, roleArn)
	common.GetAkeylessPtr(&body.Key, key)
	common.GetAkeylessPtr(&body.Description, description)
	common.GetAkeylessPtr(&body.MaxVersions, maxVersions)
	common.GetAkeylessPtr(&body.LockOnRead, lockOnRead)
	common.GetAkeylessPtr(&body.LockTtl, lockTtl)
	common.GetAkeylessPtr(&body.RotateOnUnlock, rotateOnUnlock)
	common.GetAkeylessPtr(&body.DeleteProtection, deleteProtection)
	common.GetAkeylessPtr(&body.KeepPrevVersion, keepPrevVersion)

	body.CustomField = common.CustomFieldForUpdate(d)
	_, resp, err := client.TargetUpdateAliCloud(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't update target", resp, err)
	}

	d.SetId(name)

	return nil
}

func resourceAliCloudTargetDelete(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	path := d.Id()

	deleteItem := akeyless_api.TargetDelete{
		Token: &token,
		Name:  path,
	}

	ctx := context.Background()
	_, resp, err := client.TargetDelete(ctx).Body(deleteItem).Execute()
	if err != nil {
		return common.HandleError("can't delete target", resp, err)
	}

	return nil
}

func resourceAliCloudTargetImport(d *schema.ResourceData, m interface{}) ([]*schema.ResourceData, error) {

	id := d.Id()

	err := resourceAliCloudTargetRead(d, m)
	if err != nil {
		return nil, err
	}

	err = d.Set("name", id)
	if err != nil {
		return nil, err
	}

	return []*schema.ResourceData{d}, nil
}
