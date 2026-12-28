package akeyless

import (
	"context"
	"strconv"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func resourceDynamicSecretAliCloud() *schema.Resource {
	return &schema.Resource{
		Description: "AliCloud dynamic secret resource",
		Create:      resourceDynamicSecretAliCloudCreate,
		Read:        resourceDynamicSecretAliCloudRead,
		Update:      resourceDynamicSecretAliCloudUpdate,
		Delete:      resourceDynamicSecretAliCloudDelete,
		Importer: &schema.ResourceImporter{
			State: resourceDynamicSecretAliCloudImport,
		},
		ValidateRawResourceConfigFuncs: []schema.ValidateRawResourceConfigFunc{
			common.ValidateWriteOnlyAttribute(cty.GetAttrPath("alicloud_access_secret_key"), cty.GetAttrPath("alicloud_access_secret_key_wo")),
		},
		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Dynamic secret name",
			},
			"target_name": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Name of existing target to use in dynamic secret creation",
			},
			"alicloud_access_key_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "AliCloud RAM access key ID",
			},
			"alicloud_access_secret_key": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				Description: "AliCloud RAM access key secret",
			},
			"alicloud_access_secret_key_wo": {
				Type:         schema.TypeString,
				Optional:     true,
				RequiredWith: []string{"alicloud_access_secret_key_wo_version"},
				Sensitive:    true,
				WriteOnly:    true,
				Description:  "AliCloud RAM access key secret (write-only, not stored in state). Requires Terraform 1.11+. Bump alicloud_access_secret_key_wo_version to change it.",
			},
			"alicloud_access_secret_key_wo_version": {
				Type:         schema.TypeInt,
				Optional:     true,
				RequiredWith: []string{"alicloud_access_secret_key_wo"},
				Description:  "Version trigger for alicloud_access_secret_key_wo. Increment to update the value.",
			},
			"alicloud_region": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "AliCloud region. Selects the regional STS endpoint. If empty, the global STS endpoint is used",
			},
			"alicloud_access_mode": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "ram_user",
				Description: "The type of credentials to retrieve from AliCloud. Options:[ram_user,assume_role]",
			},
			"alicloud_user_policies": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "AliCloud policies attached to the RAM user, in the form <System|Custom>:<PolicyName> (relevant only for ram_user mode). Multiple values should be separated by comma",
			},
			"alicloud_user_inline_policy": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "RAM policy document (JSON) for a custom policy created for each RAM user (relevant only for ram_user mode)",
			},
			"alicloud_user_groups": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "AliCloud user groups (relevant only for ram_user mode). Multiple values should be separated by comma",
			},
			"alicloud_user_programmatic_access": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     true,
				Description: "Enable AliCloud RAM user programmatic access (relevant only for ram_user mode)",
			},
			"alicloud_user_console_access": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "Enable AliCloud RAM user console access (relevant only for ram_user mode)",
			},
			"alicloud_role_arns": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "AliCloud role ARNs allowed in the Assume Role operation (relevant only for assume_role mode). Multiple values should be separated by comma",
			},
			"alicloud_external_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The external ID in the trust policy of the AliCloud roles (relevant only for assume_role mode)",
			},
			"alicloud_session_policy": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Session policy document (JSON) that limits the assumed role session (relevant only for assume_role mode)",
			},
			"alicloud_set_source_identity": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "Send the requester's identity as the SourceIdentity of the assumed role session, so it shows in ActionTrail (relevant only for assume_role mode). Needs sts:SetSourceIdentity in both the producer identity's policy and the role trust policy",
			},
			"alicloud_site": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "international",
				Description: "The Alibaba Cloud site of the account: international or china. It selects the console sign-in host of the RAM user",
			},
			"user_ttl": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "60m",
				Description: "User TTL",
			},
			// The API keeps the stored password settings when they are omitted on update
			// (PreserveExistingPasswordSettings), so these are Computed.
			"password_length": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "The length of the password to be generated",
			},
			"use_capital_letters": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Specifies whether the generated temporary password must contain at least one uppercase character from the ISO basic Latin alphabet (A to Z). [true/false]",
			},
			"use_lower_letters": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Specifies whether the generated temporary password must contain at least one lowercase character from the ISO basic Latin alphabet (a to z). [true/false]",
			},
			"use_numbers": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Specifies whether the generated temporary password must contain at least one numeric character (0 to 9). [true/false]",
			},
			"use_special_characters": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Specifies whether the generated temporary password must contain at least one special character. [true/false]",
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
			"encryption_key_name": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Encrypt dynamic secret details with following key",
			},
			"custom_username_template": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Customize how temporary usernames are generated using go template",
			},
			"delete_protection": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Protection from accidental deletion of this object [true/false]",
				Default:     "false",
			},
			"description": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Description of the object",
			},
			"item_custom_fields": {
				Type:        schema.TypeMap,
				Optional:    true,
				Description: "Additional custom fields to associate with the item",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"tags": {
				Type:        schema.TypeSet,
				Optional:    true,
				Description: "List of the tags attached to this secret. To specify multiple tags use argument multiple times: -t Tag1 -t Tag2",
				Elem:        &schema.Schema{Type: schema.TypeString},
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

func resourceDynamicSecretAliCloudCreate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)

	body := akeyless_api.DynamicSecretCreateAliCloud{
		Name:  name,
		Token: &token,
	}
	common.GetAkeylessPtr(&body.TargetName, d.Get("target_name").(string))
	common.GetAkeylessPtr(&body.AlicloudAccessKeyId, d.Get("alicloud_access_key_id").(string))
	common.GetAkeylessPtr(&body.AlicloudAccessSecretKey, common.EffectiveSecretValue(d, "alicloud_access_secret_key", "alicloud_access_secret_key_wo"))
	common.GetAkeylessPtr(&body.AlicloudRegion, d.Get("alicloud_region").(string))
	common.GetAkeylessPtr(&body.AlicloudAccessMode, d.Get("alicloud_access_mode").(string))
	common.GetAkeylessPtr(&body.AlicloudUserPolicies, d.Get("alicloud_user_policies").(string))
	common.GetAkeylessPtr(&body.AlicloudUserInlinePolicy, d.Get("alicloud_user_inline_policy").(string))
	common.GetAkeylessPtr(&body.AlicloudUserGroups, d.Get("alicloud_user_groups").(string))
	common.GetAkeylessPtr(&body.AlicloudUserProgrammaticAccess, d.Get("alicloud_user_programmatic_access").(bool))
	common.GetAkeylessPtr(&body.AlicloudUserConsoleAccess, d.Get("alicloud_user_console_access").(bool))
	common.GetAkeylessPtr(&body.AlicloudRoleArns, d.Get("alicloud_role_arns").(string))
	common.GetAkeylessPtr(&body.AlicloudExternalId, d.Get("alicloud_external_id").(string))
	common.GetAkeylessPtr(&body.AlicloudSessionPolicy, d.Get("alicloud_session_policy").(string))
	common.GetAkeylessPtr(&body.AlicloudSetSourceIdentity, d.Get("alicloud_set_source_identity").(bool))
	common.GetAkeylessPtr(&body.AlicloudSite, d.Get("alicloud_site").(string))
	common.GetAkeylessPtr(&body.UserTtl, d.Get("user_ttl").(string))
	common.GetAkeylessPtr(&body.PasswordLength, d.Get("password_length").(string))
	common.GetAkeylessPtr(&body.UseCapitalLetters, d.Get("use_capital_letters").(string))
	common.GetAkeylessPtr(&body.UseLowerLetters, d.Get("use_lower_letters").(string))
	common.GetAkeylessPtr(&body.UseNumbers, d.Get("use_numbers").(string))
	common.GetAkeylessPtr(&body.UseSpecialCharacters, d.Get("use_special_characters").(string))
	common.GetAkeylessPtr(&body.InputRule, common.ExpandStringList(d.Get("input_rule").([]interface{})))
	common.GetAkeylessPtr(&body.OutputRule, common.ExpandStringList(d.Get("output_rule").([]interface{})))
	common.GetAkeylessPtr(&body.ProducerEncryptionKeyName, d.Get("encryption_key_name").(string))
	common.GetAkeylessPtr(&body.CustomUsernameTemplate, d.Get("custom_username_template").(string))
	common.GetAkeylessPtr(&body.DeleteProtection, d.Get("delete_protection").(string))
	common.GetAkeylessPtr(&body.Description, d.Get("description").(string))
	common.GetAkeylessPtr(&body.Tags, common.ExpandStringList(d.Get("tags").(*schema.Set).List()))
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

	_, resp, err := client.DynamicSecretCreateAliCloud(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't create dynamic secret", resp, err)
	}

	d.SetId(name)

	return nil
}

func resourceDynamicSecretAliCloudRead(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()

	path := d.Id()

	body := akeyless_api.DynamicSecretGet{
		Name:  path,
		Token: &token,
	}

	rOut, res, err := client.DynamicSecretGet(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleReadError(d, "can't get dynamic secret value", res, err)
	}

	if rOut.UserTtl != nil {
		err = d.Set("user_ttl", *rOut.UserTtl)
		if err != nil {
			return err
		}
	}
	if rOut.AccessKeyId != nil {
		err = d.Set("alicloud_access_key_id", *rOut.AccessKeyId)
		if err != nil {
			return err
		}
	}
	if rOut.Region != nil {
		err = d.Set("alicloud_region", *rOut.Region)
		if err != nil {
			return err
		}
	}
	if rOut.AlicloudAccessMode != nil {
		err = d.Set("alicloud_access_mode", *rOut.AlicloudAccessMode)
		if err != nil {
			return err
		}
	}
	if rOut.AlicloudUserPolicies != nil {
		err = d.Set("alicloud_user_policies", *rOut.AlicloudUserPolicies)
		if err != nil {
			return err
		}
	}
	if rOut.AlicloudUserInlinePolicy != nil {
		err = d.Set("alicloud_user_inline_policy", *rOut.AlicloudUserInlinePolicy)
		if err != nil {
			return err
		}
	}
	if rOut.AlicloudUserGroups != nil {
		err = d.Set("alicloud_user_groups", *rOut.AlicloudUserGroups)
		if err != nil {
			return err
		}
	}
	if rOut.AlicloudUserProgrammaticAccess != nil {
		err = d.Set("alicloud_user_programmatic_access", *rOut.AlicloudUserProgrammaticAccess)
		if err != nil {
			return err
		}
	}
	if rOut.AlicloudUserConsoleAccess != nil {
		err = d.Set("alicloud_user_console_access", *rOut.AlicloudUserConsoleAccess)
		if err != nil {
			return err
		}
	}
	if rOut.AlicloudRoleArns != nil {
		err = d.Set("alicloud_role_arns", *rOut.AlicloudRoleArns)
		if err != nil {
			return err
		}
	}
	if rOut.AlicloudExternalId != nil {
		err = d.Set("alicloud_external_id", *rOut.AlicloudExternalId)
		if err != nil {
			return err
		}
	}
	if rOut.AlicloudSessionPolicy != nil {
		err = d.Set("alicloud_session_policy", *rOut.AlicloudSessionPolicy)
		if err != nil {
			return err
		}
	}
	if rOut.AlicloudSetSourceIdentity != nil {
		err = d.Set("alicloud_set_source_identity", *rOut.AlicloudSetSourceIdentity)
		if err != nil {
			return err
		}
	}
	if rOut.AlicloudSite != nil {
		err = d.Set("alicloud_site", *rOut.AlicloudSite)
		if err != nil {
			return err
		}
	}
	if rOut.Tags != nil {
		err = d.Set("tags", rOut.Tags)
		if err != nil {
			return err
		}
	}
	if rOut.DynamicSecretKey != nil {
		err = common.SetDataByPrefixSlash(d, "encryption_key_name", *rOut.DynamicSecretKey, d.Get("encryption_key_name").(string))
		if err != nil {
			return err
		}
	}
	if rOut.UsernameTemplate != nil {
		err = d.Set("custom_username_template", *rOut.UsernameTemplate)
		if err != nil {
			return err
		}
	}
	deleteProtectionVal := "false"
	if rOut.DeleteProtection != nil {
		deleteProtectionVal = strconv.FormatBool(*rOut.DeleteProtection)
	}
	err = d.Set("delete_protection", deleteProtectionVal)
	if err != nil {
		return err
	}
	if rOut.Metadata != nil {
		err = d.Set("description", *rOut.Metadata)
		if err != nil {
			return err
		}
	}

	if len(rOut.ItemCustomFieldsDetails) > 0 {
		customFields := make(map[string]string)
		for _, field := range rOut.ItemCustomFieldsDetails {
			if field.Name != nil && field.Value != nil {
				customFields[*field.Name] = *field.Value
			}
		}
		if len(customFields) > 0 {
			err = d.Set("item_custom_fields", customFields)
			if err != nil {
				return err
			}
		}
	}

	if rOut.ItemTargetsAssoc != nil {
		targetName := common.GetTargetName(rOut.ItemTargetsAssoc)
		err = common.SetDataByPrefixSlash(d, "target_name", targetName, d.Get("target_name").(string))
		if err != nil {
			return err
		}
	}

	if err = setDynamicSecretPasswordPolicyReadFields(d, rOut); err != nil {
		return err
	}
	if rOut.PasswordPolicyInfo != nil {
		if rOut.PasswordPolicyInfo.UseCapitalLetters != nil {
			if err = d.Set("use_capital_letters", strconv.FormatBool(*rOut.PasswordPolicyInfo.UseCapitalLetters)); err != nil {
				return err
			}
		}
		if rOut.PasswordPolicyInfo.UseLowerLetters != nil {
			if err = d.Set("use_lower_letters", strconv.FormatBool(*rOut.PasswordPolicyInfo.UseLowerLetters)); err != nil {
				return err
			}
		}
		if rOut.PasswordPolicyInfo.UseNumbers != nil {
			if err = d.Set("use_numbers", strconv.FormatBool(*rOut.PasswordPolicyInfo.UseNumbers)); err != nil {
				return err
			}
		}
		if rOut.PasswordPolicyInfo.UseSpecialCharacters != nil {
			if err = d.Set("use_special_characters", strconv.FormatBool(*rOut.PasswordPolicyInfo.UseSpecialCharacters)); err != nil {
				return err
			}
		}
	}
	if err = setAgenticRulesReadFields(d, rOut.AgenticRules); err != nil {
		return err
	}
	if err = setDynamicSecretSkipDryRunReadField(d, rOut.SkipDryRun); err != nil {
		return err
	}

	d.SetId(path)

	return nil
}

func resourceDynamicSecretAliCloudUpdate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)

	body := akeyless_api.DynamicSecretUpdateAliCloud{
		Name:  name,
		Token: &token,
	}
	common.GetAkeylessPtr(&body.TargetName, d.Get("target_name").(string))
	common.GetAkeylessPtr(&body.AlicloudAccessKeyId, d.Get("alicloud_access_key_id").(string))
	common.GetAkeylessPtr(&body.AlicloudAccessSecretKey, common.EffectiveSecretValue(d, "alicloud_access_secret_key", "alicloud_access_secret_key_wo"))
	common.GetAkeylessPtr(&body.AlicloudRegion, d.Get("alicloud_region").(string))
	common.GetAkeylessPtr(&body.AlicloudAccessMode, d.Get("alicloud_access_mode").(string))
	common.GetAkeylessPtr(&body.AlicloudUserPolicies, d.Get("alicloud_user_policies").(string))
	common.GetAkeylessPtr(&body.AlicloudUserInlinePolicy, d.Get("alicloud_user_inline_policy").(string))
	common.GetAkeylessPtr(&body.AlicloudUserGroups, d.Get("alicloud_user_groups").(string))
	common.GetAkeylessPtr(&body.AlicloudUserProgrammaticAccess, d.Get("alicloud_user_programmatic_access").(bool))
	common.GetAkeylessPtr(&body.AlicloudUserConsoleAccess, d.Get("alicloud_user_console_access").(bool))
	common.GetAkeylessPtr(&body.AlicloudRoleArns, d.Get("alicloud_role_arns").(string))
	common.GetAkeylessPtr(&body.AlicloudExternalId, d.Get("alicloud_external_id").(string))
	common.GetAkeylessPtr(&body.AlicloudSessionPolicy, d.Get("alicloud_session_policy").(string))
	common.GetAkeylessPtr(&body.AlicloudSetSourceIdentity, d.Get("alicloud_set_source_identity").(bool))
	common.GetAkeylessPtr(&body.AlicloudSite, d.Get("alicloud_site").(string))
	common.GetAkeylessPtr(&body.UserTtl, d.Get("user_ttl").(string))
	common.GetAkeylessPtr(&body.PasswordLength, d.Get("password_length").(string))
	common.GetAkeylessPtr(&body.UseCapitalLetters, d.Get("use_capital_letters").(string))
	common.GetAkeylessPtr(&body.UseLowerLetters, d.Get("use_lower_letters").(string))
	common.GetAkeylessPtr(&body.UseNumbers, d.Get("use_numbers").(string))
	common.GetAkeylessPtr(&body.UseSpecialCharacters, d.Get("use_special_characters").(string))
	common.GetAkeylessPtr(&body.InputRule, common.ExpandStringList(d.Get("input_rule").([]interface{})))
	common.GetAkeylessPtr(&body.OutputRule, common.ExpandStringList(d.Get("output_rule").([]interface{})))
	common.GetAkeylessPtr(&body.ProducerEncryptionKeyName, d.Get("encryption_key_name").(string))
	common.GetAkeylessPtr(&body.CustomUsernameTemplate, d.Get("custom_username_template").(string))
	common.GetAkeylessPtr(&body.DeleteProtection, d.Get("delete_protection").(string))
	common.GetAkeylessPtr(&body.Description, d.Get("description").(string))
	common.GetAkeylessPtr(&body.Tags, common.ExpandStringList(d.Get("tags").(*schema.Set).List()))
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

	_, resp, err := client.DynamicSecretUpdateAliCloud(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't update dynamic secret", resp, err)
	}

	d.SetId(name)

	return nil
}

func resourceDynamicSecretAliCloudDelete(d *schema.ResourceData, m interface{}) error {
	return resourceDynamicSecretDelete(d, m)
}

func resourceDynamicSecretAliCloudImport(d *schema.ResourceData, m interface{}) ([]*schema.ResourceData, error) {

	id := d.Id()

	err := resourceDynamicSecretAliCloudRead(d, m)
	if err != nil {
		return nil, err
	}

	err = d.Set("name", id)
	if err != nil {
		return nil, err
	}

	return []*schema.ResourceData{d}, nil
}
