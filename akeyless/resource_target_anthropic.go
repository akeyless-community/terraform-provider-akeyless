// generated file
package akeyless

import (
	"context"
	"strconv"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func resourceAnthropicTarget() *schema.Resource {
	return &schema.Resource{
		Description: "Anthropic Target resource",
		Create:      resourceAnthropicTargetCreate,
		Read:        resourceAnthropicTargetRead,
		Update:      resourceAnthropicTargetUpdate,
		Delete:      resourceAnthropicTargetDelete,
		Importer: &schema.ResourceImporter{
			State: resourceAnthropicTargetImport,
		},
		Schema: map[string]*schema.Schema{
			"name": {
				Type:             schema.TypeString,
				Required:         true,
				Description:      "Target name",
				ForceNew:         true,
				DiffSuppressFunc: common.DiffSuppressOnLeadingSlash,
			},
			"api_key": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				Description: "API key for Anthropic",
			},
			"compliance_key": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				Description: "Optional Compliance key for ISI scanning, next to the API key or the Gateway cloud identity",
			},
			"use_gw_cloud_identity": {
				Type:        schema.TypeBool,
				Optional:    true,
				Description: "Use the Gateway's cloud identity (Anthropic Workload Identity Federation) instead of an API key",
			},
			"wif_organization_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Anthropic organization ID (UUID), required with use-gw-cloud-identity",
			},
			"wif_service_account_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Claude service account ID (svac_...), required with use-gw-cloud-identity",
			},
			"wif_federation_rule_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Federation rule ID (fdrl_...), required with use-gw-cloud-identity",
			},
			"wif_workspace_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Workspace ID (wrkspc_...), needed only when the federation rule covers more than one workspace",
			},
			"wif_identity_token_source": {
				Type:     schema.TypeString,
				Optional: true,
				// the server stores "file" when the source is omitted with use-gw-cloud-identity
				DiffSuppressFunc: func(_, old, new string, d *schema.ResourceData) bool {
					return old == new || (old == "file" && new == "" && d.Get("use_gw_cloud_identity").(bool))
				},
				Description: "Where the Gateway reads its identity token: file (default), kubernetes, gcp, aws or azure",
			},
			"wif_azure_audience": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Identifier URI (api://<app-id>) of the Entra app registration for the Claude API audience, required with the azure source",
			},
			"anthropic_url": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Base URL of the Anthropic API",
			},
			"description": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Description of the object",
			},
			"key": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "The name of a key that used to encrypt the target secret value (if empty, the account default protectionKey key will be used)",
			},
			"max_versions": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Set the maximum number of versions, limited by the account settings defaults.",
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

func resourceAnthropicTargetCreate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)
	apiKey := d.Get("api_key").(string)
	anthropicUrl := d.Get("anthropic_url").(string)
	complianceKey := d.Get("compliance_key").(string)
	useGwCloudIdentity := d.Get("use_gw_cloud_identity").(bool)
	wifOrganizationId := d.Get("wif_organization_id").(string)
	wifServiceAccountId := d.Get("wif_service_account_id").(string)
	wifFederationRuleId := d.Get("wif_federation_rule_id").(string)
	wifWorkspaceId := d.Get("wif_workspace_id").(string)
	wifIdentityTokenSource := d.Get("wif_identity_token_source").(string)
	wifAzureAudience := d.Get("wif_azure_audience").(string)
	description := d.Get("description").(string)
	key := d.Get("key").(string)
	maxVersions := d.Get("max_versions").(string)
	deleteProtection := d.Get("delete_protection").(string)

	body := akeyless_api.TargetCreateAnthropic{
		Name:  name,
		Token: &token,
	}
	common.GetAkeylessPtr(&body.ApiKey, apiKey)
	common.GetAkeylessPtr(&body.AnthropicUrl, anthropicUrl)
	common.GetAkeylessPtr(&body.ComplianceKey, complianceKey)
	common.GetAkeylessPtr(&body.UseGwCloudIdentity, useGwCloudIdentity)
	common.GetAkeylessPtr(&body.WifOrganizationId, wifOrganizationId)
	common.GetAkeylessPtr(&body.WifServiceAccountId, wifServiceAccountId)
	common.GetAkeylessPtr(&body.WifFederationRuleId, wifFederationRuleId)
	common.GetAkeylessPtr(&body.WifWorkspaceId, wifWorkspaceId)
	common.GetAkeylessPtr(&body.WifIdentityTokenSource, wifIdentityTokenSource)
	common.GetAkeylessPtr(&body.WifAzureAudience, wifAzureAudience)
	common.GetAkeylessPtr(&body.Description, description)
	common.GetAkeylessPtr(&body.Key, key)
	common.GetAkeylessPtr(&body.MaxVersions, maxVersions)
	common.GetAkeylessPtr(&body.DeleteProtection, deleteProtection)

	_, resp, err := client.TargetCreateAnthropic(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't create Target", resp, err)
	}

	d.SetId(name)
	return nil
}

func resourceAnthropicTargetRead(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token
	ctx := context.Background()
	path := d.Id()

	body := akeyless_api.TargetGetDetails{Name: path, Token: &token}
	rOut, res, err := client.TargetGetDetails(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleReadError(d, "can't get target details", res, err)
	}

	if rOut.Value != nil && rOut.Value.AnthropicTargetDetails != nil {
		if rOut.Value.AnthropicTargetDetails.ApiKey != nil {
			if err = d.Set("api_key", *rOut.Value.AnthropicTargetDetails.ApiKey); err != nil {
				return err
			}
		}
		if rOut.Value.AnthropicTargetDetails.AnthropicUrl != nil {
			if err = d.Set("anthropic_url", *rOut.Value.AnthropicTargetDetails.AnthropicUrl); err != nil {
				return err
			}
		}
		if rOut.Value.AnthropicTargetDetails.ComplianceKey != nil {
			if err = d.Set("compliance_key", *rOut.Value.AnthropicTargetDetails.ComplianceKey); err != nil {
				return err
			}
		}
		if rOut.Value.AnthropicTargetDetails.UseGwCloudIdentity != nil {
			if err = d.Set("use_gw_cloud_identity", *rOut.Value.AnthropicTargetDetails.UseGwCloudIdentity); err != nil {
				return err
			}
		}
		if rOut.Value.AnthropicTargetDetails.WifOrganizationId != nil {
			if err = d.Set("wif_organization_id", *rOut.Value.AnthropicTargetDetails.WifOrganizationId); err != nil {
				return err
			}
		}
		if rOut.Value.AnthropicTargetDetails.WifServiceAccountId != nil {
			if err = d.Set("wif_service_account_id", *rOut.Value.AnthropicTargetDetails.WifServiceAccountId); err != nil {
				return err
			}
		}
		if rOut.Value.AnthropicTargetDetails.WifFederationRuleId != nil {
			if err = d.Set("wif_federation_rule_id", *rOut.Value.AnthropicTargetDetails.WifFederationRuleId); err != nil {
				return err
			}
		}
		if rOut.Value.AnthropicTargetDetails.WifWorkspaceId != nil {
			if err = d.Set("wif_workspace_id", *rOut.Value.AnthropicTargetDetails.WifWorkspaceId); err != nil {
				return err
			}
		}
		if rOut.Value.AnthropicTargetDetails.WifIdentityTokenSource != nil {
			if err = d.Set("wif_identity_token_source", *rOut.Value.AnthropicTargetDetails.WifIdentityTokenSource); err != nil {
				return err
			}
		}
		if rOut.Value.AnthropicTargetDetails.WifAzureAudience != nil {
			if err = d.Set("wif_azure_audience", *rOut.Value.AnthropicTargetDetails.WifAzureAudience); err != nil {
				return err
			}
		}
	}
	if rOut.Target != nil {
		if rOut.Target.Comment != nil {
			if err = d.Set("description", *rOut.Target.Comment); err != nil {
				return err
			}
		}
		if rOut.Target.ProtectionKeyName != nil {
			if err = d.Set("key", *rOut.Target.ProtectionKeyName); err != nil {
				return err
			}
		}
		if rOut.Target.DeleteProtection != nil {
			if err = d.Set("delete_protection", strconv.FormatBool(*rOut.Target.DeleteProtection)); err != nil {
				return err
			}
		}
	}

	d.SetId(path)
	return nil
}

func resourceAnthropicTargetUpdate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token
	ctx := context.Background()

	name := d.Get("name").(string)
	apiKey := d.Get("api_key").(string)
	anthropicUrl := d.Get("anthropic_url").(string)
	complianceKey := d.Get("compliance_key").(string)
	useGwCloudIdentity := d.Get("use_gw_cloud_identity").(bool)
	wifOrganizationId := d.Get("wif_organization_id").(string)
	wifServiceAccountId := d.Get("wif_service_account_id").(string)
	wifFederationRuleId := d.Get("wif_federation_rule_id").(string)
	wifWorkspaceId := d.Get("wif_workspace_id").(string)
	wifIdentityTokenSource := d.Get("wif_identity_token_source").(string)
	wifAzureAudience := d.Get("wif_azure_audience").(string)
	description := d.Get("description").(string)
	key := d.Get("key").(string)
	maxVersions := d.Get("max_versions").(string)
	deleteProtection := d.Get("delete_protection").(string)
	keepPrevVersion := d.Get("keep_prev_version").(string)

	body := akeyless_api.TargetUpdateAnthropic{Name: name, Token: &token}
	common.GetAkeylessPtr(&body.ApiKey, apiKey)
	common.GetAkeylessPtr(&body.AnthropicUrl, anthropicUrl)
	common.GetAkeylessPtr(&body.ComplianceKey, complianceKey)
	common.GetAkeylessPtr(&body.UseGwCloudIdentity, useGwCloudIdentity)
	common.GetAkeylessPtr(&body.WifOrganizationId, wifOrganizationId)
	common.GetAkeylessPtr(&body.WifServiceAccountId, wifServiceAccountId)
	common.GetAkeylessPtr(&body.WifFederationRuleId, wifFederationRuleId)
	common.GetAkeylessPtr(&body.WifWorkspaceId, wifWorkspaceId)
	common.GetAkeylessPtr(&body.WifIdentityTokenSource, wifIdentityTokenSource)
	common.GetAkeylessPtr(&body.WifAzureAudience, wifAzureAudience)
	common.GetAkeylessPtr(&body.Description, description)
	common.GetAkeylessPtr(&body.Key, key)
	common.GetAkeylessPtr(&body.MaxVersions, maxVersions)
	common.GetAkeylessPtr(&body.DeleteProtection, deleteProtection)
	common.GetAkeylessPtr(&body.KeepPrevVersion, keepPrevVersion)

	_, resp, err := client.TargetUpdateAnthropic(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't update target", resp, err)
	}
	d.SetId(name)
	return nil
}

func resourceAnthropicTargetDelete(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token
	path := d.Id()
	ctx := context.Background()
	_, _, err := client.TargetDelete(ctx).Body(akeyless_api.TargetDelete{Token: &token, Name: path}).Execute()
	return err
}

func resourceAnthropicTargetImport(d *schema.ResourceData, m interface{}) ([]*schema.ResourceData, error) {
	id := d.Id()
	if err := resourceAnthropicTargetRead(d, m); err != nil {
		return nil, err
	}
	if err := d.Set("name", id); err != nil {
		return nil, err
	}
	return []*schema.ResourceData{d}, nil
}
