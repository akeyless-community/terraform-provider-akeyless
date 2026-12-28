package akeyless

import (
	"context"
	"strconv"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

const (
	aliCloudAccessKeyRotatorType = "access-key"
	aliCloudUseUserCreds         = "use-user-creds"
	aliCloudUseSelfCreds         = "use-self-creds"
)

func resourceRotatedSecretAliCloud() *schema.Resource {
	return &schema.Resource{
		Description: "AliCloud rotated secret resource",
		Create:      resourceRotatedSecretAliCloudCreate,
		Read:        resourceRotatedSecretAliCloudRead,
		Update:      resourceRotatedSecretAliCloudUpdate,
		Delete:      resourceRotatedSecretAliCloudDelete,
		Importer: &schema.ResourceImporter{
			State: resourceRotatedSecretAliCloudImport,
		},
		ValidateRawResourceConfigFuncs: []schema.ValidateRawResourceConfigFunc{
			common.ValidateWriteOnlyAttribute(cty.GetAttrPath("access_key"), cty.GetAttrPath("access_key_wo")),
		},
		Schema: map[string]*schema.Schema{
			"custom_field": common.CustomFieldSchema(),
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Rotated secret name",
				ForceNew:    true,
			},
			"target_name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The target name to associate",
			},
			"description": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Description of the object",
			},
			"rotator_type": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "The rotator type. options: [target/access-key]",
				// The API accepts api-key as an alias of access-key.
				DiffSuppressFunc: func(_, old, new string, _ *schema.ResourceData) bool {
					return old == aliCloudAccessKeyRotatorType && new == "api-key"
				},
			},
			"authentication_credentials": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The credentials to connect with use-user-creds/use-target-creds",
				Default:     aliCloudUseUserCreds,
			},
			"access_key_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "AliCloud RAM user AccessKey ID to rotate (relevant only for rotator-type=access-key). On create with authentication-credentials=use-target-creds it may be empty, then Akeyless creates the AccessKey on the RAM user of the target and manages it",
			},
			"access_key": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Sensitive:   true,
				Description: "AliCloud RAM user AccessKey secret to rotate (relevant only for rotator-type=access-key)",
			},
			"access_key_wo": {
				Type:         schema.TypeString,
				Optional:     true,
				RequiredWith: []string{"access_key_wo_version"},
				Sensitive:    true,
				WriteOnly:    true,
				Description:  "access_key (write-only, not stored in state). Requires Terraform 1.11+. Bump access_key_wo_version to change it.",
			},
			"access_key_wo_version": {
				Type:         schema.TypeInt,
				Optional:     true,
				RequiredWith: []string{"access_key_wo"},
				Description:  "Version trigger for access_key_wo. Increment to update the value.",
			},
			"auto_rotate": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Whether to automatically rotate every --rotation-interval days, or disable existing automatic rotation [true/false]",
			},
			"rotation_interval": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The number of days to wait between every automatic key rotation (1-365)",
			},
			"rotation_hour": {
				Type:        schema.TypeInt,
				Optional:    true,
				Description: "The Hour of the rotation in UTC",
			},
			"rotation_event_in": {
				Type:        schema.TypeSet,
				Optional:    true,
				Description: "How many days before the rotation of the item would you like to be notified",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"grace_rotation": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Enable graceful rotation (keep both versions temporarily). When enabled, a new secret version is created while the previous version is kept for the grace period, so both versions exist for a limited time. [true/false]",
			},
			"grace_rotation_hour": {
				Type:        schema.TypeInt,
				Optional:    true,
				Description: "The Hour of the grace rotation in UTC",
			},
			"grace_rotation_interval": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The number of days to wait before deleting the old key (must be bigger than rotation-interval)",
			},
			"grace_rotation_timing": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "When to create the new version relative to the rotation date [after/before]",
			},
			"input_rule": {
				Type:        schema.TypeList,
				Optional:    true,
				Description: "Password input rule definitions",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"output_rule": {
				Type:        schema.TypeList,
				Optional:    true,
				Description: "Password output rule definitions",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"key": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "The name of a key that is used to encrypt the secret value (if empty, the account default protectionKey key will be used)",
			},
			"tags": {
				Type:        schema.TypeSet,
				Optional:    true,
				Description: "Add tags attached to this object",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"delete_protection": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Protection from accidental deletion of this object [true/false]",
				Default:     "false",
			},
			"item_custom_fields": {
				Type:        schema.TypeMap,
				Optional:    true,
				Description: "Additional custom fields to associate with the item",
				Elem:        &schema.Schema{Type: schema.TypeString},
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
			"keep_prev_version": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Whether to keep previous version [true/false]. If not set, use default according to account settings",
			},
			"ara_enabled": {
				Type: schema.TypeBool, Optional: true, Description: "Enable Agentic Runtime Authority",
			},
			"enable_agentic_runtime_authority": {
				Type: schema.TypeBool, Optional: true, Description: "Enable Agentic Runtime Authority",
			},
			"enable_ai_quorum": {
				Type: schema.TypeBool, Optional: true, Description: "Enable AI Quorum",
			},
			"skip_dry_run": {
				Type: schema.TypeBool, Optional: true, Description: "Skip dry run",
			},
		},
	}
}

func resourceRotatedSecretAliCloudCreate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)
	targetName := d.Get("target_name").(string)
	rotatorType := d.Get("rotator_type").(string)

	body := akeyless_api.RotatedSecretCreateAliCloud{
		Name:        name,
		TargetName:  targetName,
		RotatorType: rotatorType,
		Token:       &token,
	}
	common.GetAkeylessPtr(&body.Description, d.Get("description").(string))
	common.GetAkeylessPtr(&body.AuthenticationCredentials, d.Get("authentication_credentials").(string))
	common.GetAkeylessPtr(&body.AccessKeyId, d.Get("access_key_id").(string))
	common.GetAkeylessPtr(&body.AccessKey, common.EffectiveSecretValue(d, "access_key", "access_key_wo"))
	common.GetAkeylessPtr(&body.AutoRotate, d.Get("auto_rotate").(string))
	common.GetAkeylessPtr(&body.RotationInterval, d.Get("rotation_interval").(string))
	common.GetAkeylessPtr(&body.RotationHour, d.Get("rotation_hour").(int))
	common.GetAkeylessPtr(&body.RotationEventIn, common.ExpandStringList(d.Get("rotation_event_in").(*schema.Set).List()))
	common.GetAkeylessPtr(&body.GraceRotation, d.Get("grace_rotation").(string))
	common.GetAkeylessPtr(&body.GraceRotationHour, d.Get("grace_rotation_hour").(int))
	common.GetAkeylessPtr(&body.GraceRotationInterval, d.Get("grace_rotation_interval").(string))
	setAliCloudGraceRotationTiming(d, &body.GraceRotationTiming)
	common.GetAkeylessPtr(&body.InputRule, common.ExpandStringList(d.Get("input_rule").([]interface{})))
	common.GetAkeylessPtr(&body.OutputRule, common.ExpandStringList(d.Get("output_rule").([]interface{})))
	common.GetAkeylessPtr(&body.Key, d.Get("key").(string))
	common.GetAkeylessPtr(&body.Tags, common.ExpandStringList(d.Get("tags").(*schema.Set).List()))
	common.GetAkeylessPtr(&body.DeleteProtection, d.Get("delete_protection").(string))
	common.GetAkeylessPtr(&body.MaxVersions, d.Get("max_versions").(string))
	common.GetAkeylessPtr(&body.LockOnRead, d.Get("lock_on_read").(string))
	common.GetAkeylessPtr(&body.LockTtl, d.Get("lock_ttl").(string))
	common.GetAkeylessPtr(&body.RotateOnUnlock, d.Get("rotate_on_unlock").(string))
	itemCustomFields := common.ExpandStringMap(d.Get("item_custom_fields").(map[string]interface{}))
	if len(itemCustomFields) > 0 {
		body.ItemCustomFields = &itemCustomFields
	}

	rawConfig := d.GetRawConfig()
	if rawConfig.IsKnown() && !rawConfig.IsNull() {
		if raw := rawConfig.GetAttr("ara_enabled"); raw.IsKnown() && !raw.IsNull() {
			common.GetAkeylessPtr(&body.AraEnabled, raw.True())
		}
		if raw := rawConfig.GetAttr("enable_agentic_runtime_authority"); raw.IsKnown() && !raw.IsNull() {
			common.GetAkeylessPtr(&body.EnableAgenticRuntimeAuthority, raw.True())
		}
		if raw := rawConfig.GetAttr("enable_ai_quorum"); raw.IsKnown() && !raw.IsNull() {
			common.GetAkeylessPtr(&body.EnableAiQuorum, raw.True())
		}
		if raw := rawConfig.GetAttr("skip_dry_run"); raw.IsKnown() && !raw.IsNull() {
			common.GetAkeylessPtr(&body.SkipDryRun, raw.True())
		}
	}
	body.CustomField = common.CustomFieldForCreate(d)
	_, resp, err := client.RotatedSecretCreateAliCloud(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't create rotated secret", resp, err)
	}

	d.SetId(name)

	return nil
}

func resourceRotatedSecretAliCloudRead(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()

	path := d.Id()

	body := akeyless_api.RotatedSecretGetValue{
		Name:  path,
		Token: &token,
	}

	item := akeyless_api.DescribeItem{
		Name:         path,
		ShowVersions: akeyless_api.PtrBool(true),
		Token:        &token,
	}

	itemOut, res, err := client.DescribeItem(ctx).Body(item).Execute()
	if err != nil {
		return common.HandleReadError(d, "can't describe rotated secret", res, err)
	}

	if itemOut.ItemTargetsAssoc != nil {
		targetName := common.GetTargetName(itemOut.ItemTargetsAssoc)
		err := common.SetDataByPrefixSlash(d, "target_name", targetName, d.Get("target_name").(string))
		if err != nil {
			return err
		}
	}
	if itemOut.ItemMetadata != nil {
		err := d.Set("description", *itemOut.ItemMetadata)
		if err != nil {
			return err
		}
	}
	if itemOut.ItemTags != nil {
		err := d.Set("tags", itemOut.ItemTags)
		if err != nil {
			return err
		}
	}
	if itemOut.ProtectionKeyName != nil {
		err := d.Set("key", *itemOut.ProtectionKeyName)
		if err != nil {
			return err
		}
	}
	if itemOut.AutoRotate != nil {
		if *itemOut.AutoRotate || d.Get("auto_rotate").(string) != "" {
			err := d.Set("auto_rotate", strconv.FormatBool(*itemOut.AutoRotate))
			if err != nil {
				return err
			}
		}
	}
	if itemOut.RotationInterval != nil {
		if *itemOut.RotationInterval != 0 || d.Get("rotation_interval").(string) != "" {
			err := d.Set("rotation_interval", strconv.Itoa(int(*itemOut.RotationInterval)))
			if err != nil {
				return err
			}
		}
	}

	var rotatorType = ""

	if itemOut.ItemGeneralInfo != nil && itemOut.ItemGeneralInfo.RotatedSecretDetails != nil {
		rsd := itemOut.ItemGeneralInfo.RotatedSecretDetails
		if rsd.RotationHour != nil {
			err := d.Set("rotation_hour", *rsd.RotationHour)
			if err != nil {
				return err
			}
		}

		if rsd.RotatorType != nil {
			rotatorType = *rsd.RotatorType
			err := setAliCloudRotatorType(d, *rsd.RotatorType)
			if err != nil {
				return err
			}
		}

		if rsd.RotatorCredsType != nil {
			credsType := *rsd.RotatorCredsType
			// The API stores use-user-creds as use-self-creds; keep the configured spelling.
			if credsType == aliCloudUseSelfCreds && d.Get("authentication_credentials").(string) == aliCloudUseUserCreds {
				credsType = aliCloudUseUserCreds
			}
			err := d.Set("authentication_credentials", credsType)
			if err != nil {
				return err
			}
		}
		if rsd.GraceRotation != nil {
			if *rsd.GraceRotation || d.Get("grace_rotation").(string) != "" {
				err := d.Set("grace_rotation", strconv.FormatBool(*rsd.GraceRotation))
				if err != nil {
					return err
				}
			}
		}
		if rsd.GraceRotationHour != nil {
			err := d.Set("grace_rotation_hour", *rsd.GraceRotationHour)
			if err != nil {
				return err
			}
		}
		if rsd.GraceRotationInterval != nil {
			if *rsd.GraceRotationInterval != 0 || d.Get("grace_rotation_interval").(string) != "" {
				err := d.Set("grace_rotation_interval", strconv.Itoa(int(*rsd.GraceRotationInterval)))
				if err != nil {
					return err
				}
			}
		}
		if rsd.GraceRotationTiming != nil {
			err := d.Set("grace_rotation_timing", *rsd.GraceRotationTiming)
			if err != nil {
				return err
			}
		}
		if rsd.MaxVersions != nil {
			err := d.Set("max_versions", strconv.Itoa(int(*rsd.MaxVersions)))
			if err != nil {
				return err
			}
		}
	}

	if itemOut.ItemGeneralInfo != nil {
		info := itemOut.ItemGeneralInfo
		if info.NextRotationEvents != nil {
			if err := d.Set("rotation_event_in", common.ReadRotationEventInParam(info.NextRotationEvents)); err != nil {
				return err
			}
		}
		if info.LockOnRead != nil {
			if err := d.Set("lock_on_read", strconv.FormatBool(*info.LockOnRead)); err != nil {
				return err
			}
		}
		if info.LockTtl != nil {
			if err := d.Set("lock_ttl", strconv.FormatInt(*info.LockTtl, 10)); err != nil {
				return err
			}
		}
		if info.RotateOnUnlock != nil {
			if err := d.Set("rotate_on_unlock", strconv.FormatBool(*info.RotateOnUnlock)); err != nil {
				return err
			}
		} else if info.PendingRotateOnUnlock != nil {
			if err := d.Set("rotate_on_unlock", strconv.FormatBool(*info.PendingRotateOnUnlock)); err != nil {
				return err
			}
		}
		if err := setAgenticRulesReadFields(d, info.AgenticRules); err != nil {
			return err
		}
	}

	deleteProtectionVal := "false"
	if itemOut.DeleteProtection != nil {
		deleteProtectionVal = strconv.FormatBool(*itemOut.DeleteProtection)
	}
	err = d.Set("delete_protection", deleteProtectionVal)
	if err != nil {
		return err
	}
	if itemOut.ItemCustomFieldsDetails != nil {
		customFields := make(map[string]string)
		for _, field := range itemOut.ItemCustomFieldsDetails {
			if field.Name != nil && field.Value != nil {
				customFields[*field.Name] = *field.Value
			}
		}
		if len(customFields) > 0 {
			err := d.Set("item_custom_fields", customFields)
			if err != nil {
				return err
			}
		}
	}

	rOut, res, err := client.RotatedSecretGetValue(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleReadError(d, "can't get rotated secret value", res, err)
	}
	if err := common.SetCustomFieldFromValue(d, rOut["value"]); err != nil {
		return err
	}

	if rotatorType == common.ApiKeyRotator {
		if val, ok := rOut["value"]; ok {
			if value, ok := val.(map[string]any); ok {
				if username, ok := value["username"].(string); ok {
					err := d.Set("access_key_id", username)
					if err != nil {
						return err
					}
				}
				if password, ok := value["password"].(string); ok {
					err := common.SetSecretFromRead(d, "access_key", "access_key_wo", "access_key_wo_version", password)
					if err != nil {
						return err
					}
				}
			}
		}
	}

	d.SetId(path)

	return nil
}

func resourceRotatedSecretAliCloudUpdate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)

	// The API requires the current access-key-id and access-key on every update of an access-key rotator.
	accessKey, err := common.SecretValueForRotatedUpdate(ctx, client, token, name, d, "access_key", "access_key_wo", "password")
	if err != nil {
		return err
	}

	body := akeyless_api.RotatedSecretUpdateAliCloud{
		Name:    name,
		NewName: akeyless_api.PtrString(name),
		Token:   &token,
	}
	tags := common.ExpandStringList(d.Get("tags").(*schema.Set).List())
	add, remove, err := common.GetTagsForUpdate(d, name, token, tags, client)
	if err == nil {
		if len(add) > 0 {
			common.GetAkeylessPtr(&body.AddTag, add)
		}
		if len(remove) > 0 {
			common.GetAkeylessPtr(&body.RmTag, remove)
		}
	}

	common.GetAkeylessPtr(&body.Description, d.Get("description").(string))
	common.GetAkeylessPtr(&body.AuthenticationCredentials, d.Get("authentication_credentials").(string))
	common.GetAkeylessPtr(&body.AccessKeyId, d.Get("access_key_id").(string))
	common.SetOptionalString(&body.AccessKey, accessKey)
	common.GetAkeylessPtr(&body.AutoRotate, d.Get("auto_rotate").(string))
	common.GetAkeylessPtr(&body.RotationInterval, d.Get("rotation_interval").(string))
	common.GetAkeylessPtr(&body.RotationHour, d.Get("rotation_hour").(int))
	common.GetAkeylessPtr(&body.RotationEventIn, common.ExpandStringList(d.Get("rotation_event_in").(*schema.Set).List()))
	common.GetAkeylessPtr(&body.GraceRotation, d.Get("grace_rotation").(string))
	common.GetAkeylessPtr(&body.GraceRotationHour, d.Get("grace_rotation_hour").(int))
	common.GetAkeylessPtr(&body.GraceRotationInterval, d.Get("grace_rotation_interval").(string))
	setAliCloudGraceRotationTiming(d, &body.GraceRotationTiming)
	common.GetAkeylessPtr(&body.InputRule, common.ExpandStringList(d.Get("input_rule").([]interface{})))
	common.GetAkeylessPtr(&body.OutputRule, common.ExpandStringList(d.Get("output_rule").([]interface{})))
	common.GetAkeylessPtr(&body.Key, d.Get("key").(string))
	common.GetAkeylessPtr(&body.DeleteProtection, d.Get("delete_protection").(string))
	common.GetAkeylessPtr(&body.MaxVersions, d.Get("max_versions").(string))
	common.GetAkeylessPtr(&body.LockOnRead, d.Get("lock_on_read").(string))
	common.GetAkeylessPtr(&body.LockTtl, d.Get("lock_ttl").(string))
	common.GetAkeylessPtr(&body.RotateOnUnlock, d.Get("rotate_on_unlock").(string))
	common.GetAkeylessPtr(&body.KeepPrevVersion, d.Get("keep_prev_version").(string))
	itemCustomFields := common.ExpandStringMap(d.Get("item_custom_fields").(map[string]interface{}))
	if len(itemCustomFields) > 0 {
		body.ItemCustomFields = &itemCustomFields
	}

	rawConfig := d.GetRawConfig()
	if rawConfig.IsKnown() && !rawConfig.IsNull() {
		if raw := rawConfig.GetAttr("ara_enabled"); raw.IsKnown() && !raw.IsNull() {
			common.GetAkeylessPtr(&body.AraEnabled, raw.True())
		}
		if raw := rawConfig.GetAttr("enable_agentic_runtime_authority"); raw.IsKnown() && !raw.IsNull() {
			common.GetAkeylessPtr(&body.EnableAgenticRuntimeAuthority, raw.True())
		}
		if raw := rawConfig.GetAttr("enable_ai_quorum"); raw.IsKnown() && !raw.IsNull() {
			common.GetAkeylessPtr(&body.EnableAiQuorum, raw.True())
		}
		if raw := rawConfig.GetAttr("skip_dry_run"); raw.IsKnown() && !raw.IsNull() {
			common.GetAkeylessPtr(&body.SkipDryRun, raw.True())
		}
	}
	body.CustomField = common.CustomFieldForUpdate(d)
	_, resp, err := client.RotatedSecretUpdateAliCloud(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't update rotated secret", resp, err)
	}

	d.SetId(name)

	return nil
}

func resourceRotatedSecretAliCloudDelete(d *schema.ResourceData, m interface{}) error {
	return resourceRotatedSecretCommonDelete(d, m)
}

func resourceRotatedSecretAliCloudImport(d *schema.ResourceData, m interface{}) ([]*schema.ResourceData, error) {

	id := d.Id()

	err := resourceRotatedSecretAliCloudRead(d, m)
	if err != nil {
		return nil, err
	}

	err = d.Set("name", id)
	if err != nil {
		return nil, err
	}

	return []*schema.ResourceData{d}, nil
}

// setAliCloudRotatorType maps the stored rotator type back to the values the API accepts
// for AliCloud: access-key (stored as api-key-rotator) and target.
func setAliCloudRotatorType(d *schema.ResourceData, rotatorType string) error {
	switch rotatorType {
	case common.ApiKeyRotator:
		return d.Set("rotator_type", aliCloudAccessKeyRotatorType)
	case common.TargetRotator:
		return d.Set("rotator_type", "target")
	}
	return d.Set("rotator_type", rotatorType)
}

// setAliCloudGraceRotationTiming sends grace-rotation-timing only when grace-rotation is true:
// the API rejects the timing otherwise, and the Computed value read back from the server
// must not be sent when grace rotation is off.
func setAliCloudGraceRotationTiming(d *schema.ResourceData, timing **string) {
	graceRotation, err := strconv.ParseBool(d.Get("grace_rotation").(string))
	if err != nil || !graceRotation {
		return
	}
	if v := d.Get("grace_rotation_timing").(string); v != "" {
		*timing = akeyless_api.PtrString(v)
	}
}
