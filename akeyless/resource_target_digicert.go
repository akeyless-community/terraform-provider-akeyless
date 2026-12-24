// generated file
package akeyless

import (
	"context"
	"strconv"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func resourceDigicertTarget() *schema.Resource {
	return &schema.Resource{
		Description: "DigiCert Target resource",
		Create:      resourceDigicertTargetCreate,
		Read:        resourceDigicertTargetRead,
		Update:      resourceDigicertTargetUpdate,
		Delete:      resourceDigicertTargetDelete,
		Importer: &schema.ResourceImporter{
			State: resourceDigicertTargetImport,
		},
		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Target name",
				ForceNew:    true,
			},
			"email": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Email address for ACME account registration",
			},
			"acme_challenge": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "ACME challenge type. Options: [dns]",
				Default:     "dns",
			},
			"digicert_url": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "DigiCert ACME endpoint selector. Options: [us-production/eu-production/us-demo/eu-demo]",
				Default:     "us-production",
			},
			"dns_target_creds": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Name of existing cloud target for DNS credentials. Required when challenge type is dns. Supported providers: AWS, Azure, GCP, Cloudflare",
			},
			"eab_hmac_key": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				Description: "External Account Binding HMAC key (required for ACME account bootstrap on create)",
			},
			"eab_key_id": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "External Account Binding key identifier (required for ACME account bootstrap on create)",
			},
			"gcp_project": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "GCP Cloud DNS project ID. Optional and can be derived from service account",
			},
			"hosted_zone": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "AWS Route53 hosted zone ID. Required when DNS credentials target is AWS",
			},
			"dns_zone": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Cloudflare DNS zone identifier. Required when DNS credentials target is Cloudflare",
			},
			"resource_group": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Azure resource group name. Required when DNS credentials target is Azure",
			},
			"timeout": {
				Type:             schema.TypeString,
				Optional:         true,
				DiffSuppressFunc: common.DiffSuppressDuration,
				Description:      "Timeout for challenge validation",
				Default:          "5m",
			},
			"dns_propagation_wait": {
				Type:             schema.TypeString,
				Optional:         true,
				DiffSuppressFunc: common.DiffSuppressDuration,
				Description:      "Fixed wait after TXT publish (e.g. 30s, 2m). If omitted with pre-check on, no extra sleep (polling only). If omitted with dns_skip_precheck, gateway uses 30s. DNS challenge only",
			},
			"dns_resolvers": {
				Type:        schema.TypeList,
				Optional:    true,
				Description: "Custom DNS resolvers (ip:port) for DNS-01. If omitted, Lego uses /etc/resolv.conf or Google Public DNS. DNS challenge only",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"dns_skip_precheck": {
				Type:        schema.TypeBool,
				Optional:    true,
				Description: "Skip DNS TXT pre-check before CA validation. If dns_propagation_wait is omitted and this flag is set, gateway waits 30s before CA validation. DNS challenge only",
			},
			"dns_timeout": {
				Type:             schema.TypeString,
				Optional:         true,
				DiffSuppressFunc: common.DiffSuppressDuration,
				Description:      "Per-query DNS lookup timeout during pre-check (e.g. 10s), not total poll time. If omitted with pre-check on, Lego library default applies (10s per query on Linux). Ignored when dns_skip_precheck is set. DNS challenge only",
			},
			"cert_central_api_key": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				Description: "DigiCert CertCentral API key. Optional - when set, certificate renewal reissues the existing DigiCert order instead of placing a new (billable) order. DNS challenge and production endpoints only",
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
		},
	}
}

func resourceDigicertTargetCreate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)
	email := d.Get("email").(string)
	acmeChallenge := d.Get("acme_challenge").(string)
	digicertUrl := d.Get("digicert_url").(string)
	dnsTargetCreds := d.Get("dns_target_creds").(string)
	eabHmacKey := d.Get("eab_hmac_key").(string)
	eabKeyId := d.Get("eab_key_id").(string)
	gcpProject := d.Get("gcp_project").(string)
	hostedZone := d.Get("hosted_zone").(string)
	dnsZone := d.Get("dns_zone").(string)
	resourceGroup := d.Get("resource_group").(string)
	timeout := d.Get("timeout").(string)
	dnsPropagationWait := d.Get("dns_propagation_wait").(string)
	dnsResolvers := common.ExpandStringList(d.Get("dns_resolvers").([]interface{}))
	dnsSkipPrecheck := d.Get("dns_skip_precheck").(bool)
	dnsTimeout := d.Get("dns_timeout").(string)
	certCentralApiKey := d.Get("cert_central_api_key").(string)
	description := d.Get("description").(string)
	key := d.Get("key").(string)
	maxVersions := d.Get("max_versions").(string)
	deleteProtection := d.Get("delete_protection").(string)

	body := akeyless_api.TargetCreateDigiCert{
		Name:  name,
		Email: email,
		Token: &token,
	}
	common.GetAkeylessPtr(&body.AcmeChallenge, acmeChallenge)
	common.GetAkeylessPtr(&body.DigicertUrl, digicertUrl)
	common.GetAkeylessPtr(&body.DnsTargetCreds, dnsTargetCreds)
	common.GetAkeylessPtr(&body.EabHmacKey, eabHmacKey)
	common.GetAkeylessPtr(&body.EabKeyId, eabKeyId)
	common.GetAkeylessPtr(&body.GcpProject, gcpProject)
	common.GetAkeylessPtr(&body.HostedZone, hostedZone)
	common.GetAkeylessPtr(&body.DnsZone, dnsZone)
	common.GetAkeylessPtr(&body.ResourceGroup, resourceGroup)
	common.GetAkeylessPtr(&body.Timeout, timeout)
	common.GetAkeylessPtr(&body.DnsPropagationWait, dnsPropagationWait)
	common.GetAkeylessPtr(&body.DnsResolvers, dnsResolvers)
	common.GetAkeylessPtr(&body.DnsSkipPrecheck, dnsSkipPrecheck)
	common.GetAkeylessPtr(&body.DnsTimeout, dnsTimeout)
	common.GetAkeylessPtr(&body.CertCentralApiKey, certCentralApiKey)
	common.GetAkeylessPtr(&body.Description, description)
	common.GetAkeylessPtr(&body.Key, key)
	common.GetAkeylessPtr(&body.MaxVersions, maxVersions)
	common.GetAkeylessPtr(&body.DeleteProtection, deleteProtection)

	_, resp, err := client.TargetCreateDigiCert(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("failed to create target", resp, err)
	}

	d.SetId(name)

	return nil
}

func resourceDigicertTargetRead(d *schema.ResourceData, m interface{}) error {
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
		return common.HandleReadError(d, "failed to get target details", res, err)
	}

	if rOut.Value != nil && rOut.Value.DigicertTargetDetails != nil {
		details := rOut.Value.DigicertTargetDetails
		if details.Email != nil {
			err = d.Set("email", *details.Email)
			if err != nil {
				return err
			}
		}
		if details.ChallengeType != nil {
			err = d.Set("acme_challenge", *details.ChallengeType)
			if err != nil {
				return err
			}
		}
		if details.DigicertDirectoryType != nil {
			err = d.Set("digicert_url", *details.DigicertDirectoryType)
			if err != nil {
				return err
			}
		}
		if details.DnsTargetName != nil {
			err = d.Set("dns_target_creds", *details.DnsTargetName)
			if err != nil {
				return err
			}
		}
		if details.EabHmacKey != nil {
			err = d.Set("eab_hmac_key", *details.EabHmacKey)
			if err != nil {
				return err
			}
		}
		if details.EabKeyId != nil {
			err = d.Set("eab_key_id", *details.EabKeyId)
			if err != nil {
				return err
			}
		}
		if details.GcpProject != nil {
			err = d.Set("gcp_project", *details.GcpProject)
			if err != nil {
				return err
			}
		}
		if details.HostedZone != nil {
			err = d.Set("hosted_zone", *details.HostedZone)
			if err != nil {
				return err
			}
		}
		if details.DnsZone != nil {
			err = d.Set("dns_zone", *details.DnsZone)
			if err != nil {
				return err
			}
		}
		if details.ResourceGroup != nil {
			err = d.Set("resource_group", *details.ResourceGroup)
			if err != nil {
				return err
			}
		}
		if details.Timeout != nil {
			timeout := *details.Timeout
			duration := common.ConvertNanoSecondsIntoDurationString(timeout)
			err = d.Set("timeout", duration)
			if err != nil {
				return err
			}
		}
		if details.DnsPropagationWait != nil {
			err = d.Set("dns_propagation_wait", common.ConvertNanoSecondsIntoDurationString(*details.DnsPropagationWait))
			if err != nil {
				return err
			}
		}
		if details.DnsResolvers != nil {
			err = d.Set("dns_resolvers", details.DnsResolvers)
			if err != nil {
				return err
			}
		}
		if details.DnsSkipPrecheck != nil {
			err = d.Set("dns_skip_precheck", *details.DnsSkipPrecheck)
			if err != nil {
				return err
			}
		}
		if details.DnsTimeout != nil {
			err = d.Set("dns_timeout", common.ConvertNanoSecondsIntoDurationString(*details.DnsTimeout))
			if err != nil {
				return err
			}
		}
		if details.CertCentralApiKey != nil {
			err = d.Set("cert_central_api_key", *details.CertCentralApiKey)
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
	}

	d.SetId(path)

	return nil
}

func resourceDigicertTargetUpdate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)
	email := d.Get("email").(string)
	acmeChallenge := d.Get("acme_challenge").(string)
	digicertUrl := d.Get("digicert_url").(string)
	dnsTargetCreds := d.Get("dns_target_creds").(string)
	eabHmacKey := d.Get("eab_hmac_key").(string)
	eabKeyId := d.Get("eab_key_id").(string)
	gcpProject := d.Get("gcp_project").(string)
	hostedZone := d.Get("hosted_zone").(string)
	dnsZone := d.Get("dns_zone").(string)
	resourceGroup := d.Get("resource_group").(string)
	timeout := d.Get("timeout").(string)
	dnsPropagationWait := d.Get("dns_propagation_wait").(string)
	dnsResolvers := common.ExpandStringList(d.Get("dns_resolvers").([]interface{}))
	dnsSkipPrecheck := d.Get("dns_skip_precheck").(bool)
	dnsTimeout := d.Get("dns_timeout").(string)
	certCentralApiKey := d.Get("cert_central_api_key").(string)
	description := d.Get("description").(string)
	key := d.Get("key").(string)
	maxVersions := d.Get("max_versions").(string)
	keepPrevVersion := d.Get("keep_prev_version").(string)
	deleteProtection := d.Get("delete_protection").(string)

	body := akeyless_api.TargetUpdateDigiCert{
		Name:  name,
		Email: email,
		Token: &token,
	}
	common.GetAkeylessPtr(&body.AcmeChallenge, acmeChallenge)
	common.GetAkeylessPtr(&body.DigicertUrl, digicertUrl)
	common.GetAkeylessPtr(&body.DnsTargetCreds, dnsTargetCreds)
	common.GetAkeylessPtr(&body.EabHmacKey, eabHmacKey)
	common.GetAkeylessPtr(&body.EabKeyId, eabKeyId)
	common.GetAkeylessPtr(&body.GcpProject, gcpProject)
	common.GetAkeylessPtr(&body.HostedZone, hostedZone)
	common.GetAkeylessPtr(&body.DnsZone, dnsZone)
	common.GetAkeylessPtr(&body.ResourceGroup, resourceGroup)
	common.GetAkeylessPtr(&body.Timeout, timeout)
	common.GetAkeylessPtr(&body.DnsPropagationWait, dnsPropagationWait)
	common.GetAkeylessPtr(&body.DnsResolvers, dnsResolvers)
	common.GetAkeylessPtr(&body.DnsSkipPrecheck, dnsSkipPrecheck)
	common.GetAkeylessPtr(&body.DnsTimeout, dnsTimeout)
	common.GetAkeylessPtr(&body.CertCentralApiKey, certCentralApiKey)
	common.GetAkeylessPtr(&body.Description, description)
	common.GetAkeylessPtr(&body.Key, key)
	common.GetAkeylessPtr(&body.MaxVersions, maxVersions)
	common.GetAkeylessPtr(&body.KeepPrevVersion, keepPrevVersion)
	common.GetAkeylessPtr(&body.DeleteProtection, deleteProtection)

	_, resp, err := client.TargetUpdateDigiCert(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("failed to update target", resp, err)
	}

	d.SetId(name)

	return nil
}

func resourceDigicertTargetDelete(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	path := d.Id()

	deleteItem := akeyless_api.TargetDelete{
		Token: &token,
		Name:  path,
	}

	ctx := context.Background()
	_, _, err := client.TargetDelete(ctx).Body(deleteItem).Execute()
	if err != nil {
		return err
	}

	return nil
}

func resourceDigicertTargetImport(d *schema.ResourceData, m interface{}) ([]*schema.ResourceData, error) {

	id := d.Id()

	err := resourceDigicertTargetRead(d, m)
	if err != nil {
		return nil, err
	}

	err = d.Set("name", id)
	if err != nil {
		return nil, err
	}

	return []*schema.ResourceData{d}, nil
}
