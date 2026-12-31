package akeyless

import (
	"context"
	"strconv"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func resourceCustomLLMTarget() *schema.Resource {
	return &schema.Resource{
		Description: "Custom LLM Target resource for an OpenAI-compatible provider",
		Create:      resourceCustomLLMTargetCreate,
		Read:        resourceCustomLLMTargetRead,
		Update:      resourceCustomLLMTargetUpdate,
		Delete:      resourceCustomLLMTargetDelete,
		Importer: &schema.ResourceImporter{
			State: resourceCustomLLMTargetImport,
		},
		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Target name",
				ForceNew:    true,
			},
			"custom_llm_url": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Custom LLM provider base URL, for example https://llm.company.com/v1",
			},
			"api_key": {
				Type:        schema.TypeString,
				Required:    true,
				Sensitive:   true,
				Description: "Custom LLM provider API key, sent as Authorization: Bearer",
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
				Computed:    true,
				Description: "Set the maximum number of versions, limited by the account settings defaults.",
			},
			"keep_prev_version": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Whether to keep previous version [true/false]. If not set, use default according to account settings",
			},
			"delete_protection": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "false",
				Description: "Protection from accidental deletion of this object [true/false]",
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
		},
	}
}

func resourceCustomLLMTargetCreate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)
	customLlmUrl := d.Get("custom_llm_url").(string)
	apiKey := d.Get("api_key").(string)
	description := d.Get("description").(string)
	key := d.Get("key").(string)
	maxVersions := d.Get("max_versions").(string)
	deleteProtection := d.Get("delete_protection").(string)
	lockOnRead := d.Get("lock_on_read").(string)
	lockTtl := d.Get("lock_ttl").(string)
	rotateOnUnlock := d.Get("rotate_on_unlock").(string)

	body := akeyless_api.TargetCreateCustomLLM{
		Name:  name,
		Token: &token,
	}
	common.GetAkeylessPtr(&body.CustomLlmUrl, customLlmUrl)
	common.GetAkeylessPtr(&body.ApiKey, apiKey)
	common.GetAkeylessPtr(&body.Description, description)
	common.GetAkeylessPtr(&body.Key, key)
	common.GetAkeylessPtr(&body.MaxVersions, maxVersions)
	common.GetAkeylessPtr(&body.DeleteProtection, deleteProtection)
	common.GetAkeylessPtr(&body.LockOnRead, lockOnRead)
	common.GetAkeylessPtr(&body.LockTtl, lockTtl)
	common.GetAkeylessPtr(&body.RotateOnUnlock, rotateOnUnlock)

	_, resp, err := client.TargetCreateCustomLLM(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't create Target", resp, err)
	}

	d.SetId(name)

	return nil
}

func resourceCustomLLMTargetRead(d *schema.ResourceData, m interface{}) error {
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

	if rOut.Value != nil && rOut.Value.CustomLlmTargetDetails != nil {
		details := rOut.Value.CustomLlmTargetDetails
		if details.CustomLlmUrl != nil {
			err = d.Set("custom_llm_url", *details.CustomLlmUrl)
			if err != nil {
				return err
			}
		}
		if details.ApiKey != nil {
			err = d.Set("api_key", *details.ApiKey)
			if err != nil {
				return err
			}
		}
	}

	if rOut.Target != nil {
		if rOut.Target.Comment != nil {
			err = d.Set("description", *rOut.Target.Comment)
			if err != nil {
				return err
			}
		}
		if rOut.Target.ProtectionKeyName != nil {
			err = d.Set("key", *rOut.Target.ProtectionKeyName)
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
	}

	d.SetId(path)

	return nil
}

func resourceCustomLLMTargetUpdate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)
	customLlmUrl := d.Get("custom_llm_url").(string)
	apiKey := d.Get("api_key").(string)
	description := d.Get("description").(string)
	key := d.Get("key").(string)
	maxVersions := d.Get("max_versions").(string)
	keepPrevVersion := d.Get("keep_prev_version").(string)
	deleteProtection := d.Get("delete_protection").(string)
	lockOnRead := d.Get("lock_on_read").(string)
	lockTtl := d.Get("lock_ttl").(string)
	rotateOnUnlock := d.Get("rotate_on_unlock").(string)

	body := akeyless_api.TargetUpdateCustomLLM{
		Name:  name,
		Token: &token,
	}
	common.GetAkeylessPtr(&body.NewName, name)
	common.GetAkeylessPtr(&body.CustomLlmUrl, customLlmUrl)
	common.GetAkeylessPtr(&body.ApiKey, apiKey)
	common.GetAkeylessPtr(&body.Description, description)
	common.GetAkeylessPtr(&body.Key, key)
	common.GetAkeylessPtr(&body.MaxVersions, maxVersions)
	common.GetAkeylessPtr(&body.KeepPrevVersion, keepPrevVersion)
	common.GetAkeylessPtr(&body.DeleteProtection, deleteProtection)
	common.GetAkeylessPtr(&body.LockOnRead, lockOnRead)
	common.GetAkeylessPtr(&body.LockTtl, lockTtl)
	common.GetAkeylessPtr(&body.RotateOnUnlock, rotateOnUnlock)

	_, resp, err := client.TargetUpdateCustomLLM(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't update target", resp, err)
	}

	d.SetId(name)

	return nil
}

func resourceCustomLLMTargetDelete(d *schema.ResourceData, m interface{}) error {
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

func resourceCustomLLMTargetImport(d *schema.ResourceData, m interface{}) ([]*schema.ResourceData, error) {

	id := d.Id()

	err := resourceCustomLLMTargetRead(d, m)
	if err != nil {
		return nil, err
	}

	err = d.Set("name", id)
	if err != nil {
		return nil, err
	}

	return []*schema.ResourceData{d}, nil
}
