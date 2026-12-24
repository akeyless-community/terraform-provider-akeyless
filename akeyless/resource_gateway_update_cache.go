// generated file
package akeyless

import (
	"context"
	"strconv"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func resourceGatewayUpdateCache() *schema.Resource {
	return &schema.Resource{
		Description:   "Cache settings",
		Create:        resourceGatewayUpdateCacheUpdate,
		Read:          resourceGatewayUpdateCacheRead,
		Update:        resourceGatewayUpdateCacheUpdate,
		DeleteContext: resourceGatewayUpdateCacheDelete,
		Importer: &schema.ResourceImporter{
			State: resourceGatewayUpdateCacheImport,
		},
		Schema: map[string]*schema.Schema{
			"enable_cache": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Enable cache [true/false]",
				Default:     "false",
			},
			"stale_timeout": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Stale timeout in minutes, cache entries which are not accessed within timeout will be removed from cache",
				Default:     "60",
			},
			"enable_proactive": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Enable proactive caching [true/false]",
				Default:     "false",
			},
			"minimum_fetch_interval": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "When using Cache or/and Proactive Cache, additional secrets will be fetched upon requesting a secret, based on the requestor's access policy. Define minimum fetching interval to avoid over fetching in a given time frame",
				Default:     "5",
			},
			"backup_interval": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Secure backup interval in minutes. To ensure service continuity in case of power cycle and network outage secrets will be backed up periodically per backup interval",
				Default:     "1",
			},
			"cache_item_metadata": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Serve item metadata (describe-item and classic key details) from an on-demand cache, refreshed after the minimum fetching interval [true/false]",
			},
			"cache_encryption_key": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Cache encryption key",
			},
			"new_proactive_cache_enable": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "New proactive cache enable flag",
			},
		},
	}
}

func resourceGatewayUpdateCacheRead(d *schema.ResourceData, m interface{}) error {

	rOut, err := getGwCacheConfig(m)
	if err != nil {
		return err
	}

	if rOut.CacheEnable != nil {
		err := d.Set("enable_cache", strconv.FormatBool(*rOut.CacheEnable))
		if err != nil {
			return err
		}
	}
	if rOut.CacheTtl != nil {
		err := d.Set("stale_timeout", *rOut.CacheTtl)
		if err != nil {
			return err
		}
	}
	if rOut.ProactiveCacheEnable != nil {
		err := d.Set("enable_proactive", strconv.FormatBool(*rOut.ProactiveCacheEnable))
		if err != nil {
			return err
		}
	}
	if rOut.ProactiveCacheMinimumFetchingTime != nil {
		err := d.Set("minimum_fetch_interval", *rOut.ProactiveCacheMinimumFetchingTime)
		if err != nil {
			return err
		}
	}
	if rOut.ProactiveCacheDumpInterval != nil {
		err := d.Set("backup_interval", *rOut.ProactiveCacheDumpInterval)
		if err != nil {
			return err
		}
	}
	if rOut.CacheEncryptionKey != nil {
		err := d.Set("cache_encryption_key", *rOut.CacheEncryptionKey)
		if err != nil {
			return err
		}
	}
	if rOut.NewProactiveCacheEnable != nil {
		err := d.Set("new_proactive_cache_enable", *rOut.NewProactiveCacheEnable)
		if err != nil {
			return err
		}
	}
	if rOut.CacheItemMetadata != nil {
		err := d.Set("cache_item_metadata", strconv.FormatBool(*rOut.CacheItemMetadata))
		if err != nil {
			return err
		}
	}

	return nil
}

func resourceGatewayUpdateCacheUpdate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	enableCache := d.Get("enable_cache").(string)
	staleTimeout := d.Get("stale_timeout").(string)
	enableProactive := d.Get("enable_proactive").(string)
	minimumFetchInterval := d.Get("minimum_fetch_interval").(string)
	backupInterval := d.Get("backup_interval").(string)
	cacheItemMetadata := d.Get("cache_item_metadata").(string)

	body := akeyless_api.GatewayUpdateCache{
		Token: &token,
	}
	common.GetAkeylessPtr(&body.EnableCache, enableCache)
	common.GetAkeylessPtr(&body.StaleTimeout, staleTimeout)
	common.GetAkeylessPtr(&body.EnableProactive, enableProactive)
	common.GetAkeylessPtr(&body.MinimumFetchInterval, minimumFetchInterval)
	common.GetAkeylessPtr(&body.BackupInterval, backupInterval)
	common.GetAkeylessPtr(&body.CacheItemMetadata, cacheItemMetadata)

	_, resp, err := client.GatewayUpdateCache(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't update cache settings", resp, err)
	}

	if d.Id() == "" {
		id := uuid.New().String()
		d.SetId(id)
	}

	return nil
}

func resourceGatewayUpdateCacheDelete(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {

	return diag.Diagnostics{common.WarningDiagnostics("Destroying the Gateway configuration is not supported. To make changes, please update the configuration explicitly using the update endpoint or delete the Gateway cluster manually.")}
}

func resourceGatewayUpdateCacheImport(d *schema.ResourceData, m interface{}) ([]*schema.ResourceData, error) {

	rOut, err := getGwCacheConfig(m)
	if err != nil {
		return nil, err
	}

	if rOut.CacheEnable != nil {
		err := d.Set("enable_cache", strconv.FormatBool(*rOut.CacheEnable))
		if err != nil {
			return nil, err
		}
	}
	if rOut.CacheTtl != nil {
		err := d.Set("stale_timeout", *rOut.CacheTtl)
		if err != nil {
			return nil, err
		}
	}
	if rOut.ProactiveCacheEnable != nil {
		err := d.Set("enable_proactive", strconv.FormatBool(*rOut.ProactiveCacheEnable))
		if err != nil {
			return nil, err
		}
	}
	if rOut.ProactiveCacheMinimumFetchingTime != nil {
		err := d.Set("minimum_fetch_interval", *rOut.ProactiveCacheMinimumFetchingTime)
		if err != nil {
			return nil, err
		}
	}
	if rOut.ProactiveCacheDumpInterval != nil {
		err := d.Set("backup_interval", *rOut.ProactiveCacheDumpInterval)
		if err != nil {
			return nil, err
		}
	}
	if rOut.CacheEncryptionKey != nil {
		err := d.Set("cache_encryption_key", *rOut.CacheEncryptionKey)
		if err != nil {
			return nil, err
		}
	}
	if rOut.NewProactiveCacheEnable != nil {
		err := d.Set("new_proactive_cache_enable", *rOut.NewProactiveCacheEnable)
		if err != nil {
			return nil, err
		}
	}
	if rOut.CacheItemMetadata != nil {
		err := d.Set("cache_item_metadata", strconv.FormatBool(*rOut.CacheItemMetadata))
		if err != nil {
			return nil, err
		}
	}

	return []*schema.ResourceData{d}, nil
}

func getGwCacheConfig(m interface{}) (*akeyless_api.CacheConfigPart, error) {

	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()

	body := akeyless_api.GatewayGetCache{
		Token: &token,
	}

	rOut, resp, err := client.GatewayGetCache(ctx).Body(body).Execute()
	if err != nil {
		return nil, common.HandleError("can't get cache settings", resp, err)
	}

	return rOut, nil
}
