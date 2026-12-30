package akeyless

import (
	"context"
	"encoding/base64"
	"fmt"
	"strconv"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func resourceGenericACMETarget() *schema.Resource {
	return &schema.Resource{
		Description: "Generic ACME Target resource. The ACME account is registered on the gateway at the first certificate issuance",
		Create:      resourceGenericACMETargetCreate,
		Read:        resourceGenericACMETargetRead,
		Update:      resourceGenericACMETargetUpdate,
		Delete:      resourceGenericACMETargetDelete,
		Importer: &schema.ResourceImporter{
			State: resourceGenericACMETargetImport,
		},
		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Target name",
				ForceNew:    true,
			},
			"acme_url": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "ACME directory URL (https only). Cannot be updated",
			},
			"email": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "Email address for ACME account registration. Cannot be changed after the ACME account is registered, unless the same update replaces the EAB",
			},
			"acme_challenge": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "dns",
				Description: "ACME challenge type. Options: [dns/http/none]. With none, every authorization must already be valid at the CA (EAB required)",
			},
			"acme_ca_certificate": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Base64-encoded PEM CA certificate(s) used to verify a private or self-hosted ACME server (at most 64 KiB, 10 certificates). When set, it replaces the system trust store. Cannot be removed from an existing target",
			},
			"eab_key_id": {
				Type:         schema.TypeString,
				Optional:     true,
				RequiredWith: []string{"eab_hmac_key"},
				Description:  "External Account Binding key identifier. Must be set together with eab_hmac_key. Required with acme_challenge=none. Sent only when the EAB pair changes: a new pair replaces the EAB and resets the ACME account; the next certificate issuance registers a new account. Not read back, because the gateway clears the EAB once the ACME account is registered",
			},
			"eab_hmac_key": {
				Type:         schema.TypeString,
				Optional:     true,
				Sensitive:    true,
				RequiredWith: []string{"eab_key_id"},
				Description:  "External Account Binding HMAC key (base64url). Must be set together with eab_key_id. Required with acme_challenge=none. Sent only when the EAB pair changes: a new pair replaces the EAB and resets the ACME account; the next certificate issuance registers a new account. Not read back, because the gateway masks it",
			},
			"dns_target_creds": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Name of an existing cloud target that holds DNS provider credentials (supported: [AWS/Azure/GCP/Cloudflare/custom-dns]). Relevant only when acme_challenge=dns",
			},
			"hosted_zone": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Hosted zone identifier. Relevant only when acme_challenge=dns and the DNS credentials target is AWS",
			},
			"dns_zone": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Cloudflare DNS zone identifier. Relevant only when acme_challenge=dns and the DNS credentials target is Cloudflare",
			},
			"resource_group": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Azure resource group name. Relevant only when acme_challenge=dns and the DNS credentials target is Azure",
			},
			"gcp_project": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "GCP project ID. Optional - can be derived from service account. Relevant only when acme_challenge=dns and the DNS credentials target is GCP",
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
			"dns_propagation_wait": {
				Type:             schema.TypeString,
				Optional:         true,
				DiffSuppressFunc: common.DiffSuppressDuration,
				Description:      "Fixed wait after TXT publish (e.g. 30s, 2m). If omitted with pre-check on, no extra sleep (polling only). If omitted with dns_skip_precheck, gateway uses 30s. At most 3m for the acme target. DNS challenge only",
			},
			"dns_timeout": {
				Type:             schema.TypeString,
				Optional:         true,
				DiffSuppressFunc: common.DiffSuppressDuration,
				Description:      "Per-query DNS lookup timeout during pre-check (e.g. 10s), not total poll time. If omitted with pre-check on, Lego library default applies (10s per query on Linux). Ignored when dns_skip_precheck is set. DNS challenge only",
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
			"account_url": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "ACME account URL, set by the gateway after the ACME account is registered",
			},
		},
	}
}

func resourceGenericACMETargetCreate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)
	acmeUrl := d.Get("acme_url").(string)
	email := d.Get("email").(string)
	acmeChallenge := d.Get("acme_challenge").(string)
	acmeCaCertificate := d.Get("acme_ca_certificate").(string)
	eabKeyId := d.Get("eab_key_id").(string)
	eabHmacKey := d.Get("eab_hmac_key").(string)
	dnsTargetCreds := d.Get("dns_target_creds").(string)
	hostedZone := d.Get("hosted_zone").(string)
	dnsZone := d.Get("dns_zone").(string)
	resourceGroup := d.Get("resource_group").(string)
	gcpProject := d.Get("gcp_project").(string)
	dnsResolvers := common.ExpandStringList(d.Get("dns_resolvers").([]interface{}))
	dnsSkipPrecheck := d.Get("dns_skip_precheck").(bool)
	dnsPropagationWait := d.Get("dns_propagation_wait").(string)
	dnsTimeout := d.Get("dns_timeout").(string)
	description := d.Get("description").(string)
	key := d.Get("key").(string)
	maxVersions := d.Get("max_versions").(string)
	deleteProtection := d.Get("delete_protection").(string)
	lockOnRead := d.Get("lock_on_read").(string)
	lockTtl := d.Get("lock_ttl").(string)
	rotateOnUnlock := d.Get("rotate_on_unlock").(string)

	body := akeyless_api.TargetCreateGenericACME{
		Name:    name,
		AcmeUrl: acmeUrl,
		Email:   email,
		Token:   &token,
	}
	common.GetAkeylessPtr(&body.AcmeChallenge, acmeChallenge)
	common.GetAkeylessPtr(&body.AcmeCaCertificate, acmeCaCertificate)
	common.GetAkeylessPtr(&body.EabKeyId, eabKeyId)
	common.GetAkeylessPtr(&body.EabHmacKey, eabHmacKey)
	common.GetAkeylessPtr(&body.DnsTargetCreds, dnsTargetCreds)
	common.GetAkeylessPtr(&body.HostedZone, hostedZone)
	common.GetAkeylessPtr(&body.DnsZone, dnsZone)
	common.GetAkeylessPtr(&body.ResourceGroup, resourceGroup)
	common.GetAkeylessPtr(&body.GcpProject, gcpProject)
	if len(dnsResolvers) > 0 {
		common.GetAkeylessPtr(&body.DnsResolvers, dnsResolvers)
	}
	common.GetAkeylessPtr(&body.DnsSkipPrecheck, dnsSkipPrecheck)
	common.GetAkeylessPtr(&body.DnsPropagationWait, dnsPropagationWait)
	common.GetAkeylessPtr(&body.DnsTimeout, dnsTimeout)
	common.GetAkeylessPtr(&body.Description, description)
	common.GetAkeylessPtr(&body.Key, key)
	common.GetAkeylessPtr(&body.MaxVersions, maxVersions)
	common.GetAkeylessPtr(&body.DeleteProtection, deleteProtection)
	common.GetAkeylessPtr(&body.LockOnRead, lockOnRead)
	common.GetAkeylessPtr(&body.LockTtl, lockTtl)
	common.GetAkeylessPtr(&body.RotateOnUnlock, rotateOnUnlock)

	_, resp, err := client.TargetCreateGenericACME(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("failed to create target", resp, err)
	}

	d.SetId(name)

	return nil
}

func resourceGenericACMETargetRead(d *schema.ResourceData, m interface{}) error {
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

	if rOut.Value != nil && rOut.Value.GenericAcmeTargetDetails != nil {
		details := rOut.Value.GenericAcmeTargetDetails
		if details.AcmeUrl != nil {
			err = d.Set("acme_url", *details.AcmeUrl)
			if err != nil {
				return err
			}
		}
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
		if details.CaCertificate != nil {
			err = d.Set("acme_ca_certificate", genericACMECACertificateForState(d.Get("acme_ca_certificate").(string), *details.CaCertificate))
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
		if details.GcpProject != nil {
			err = d.Set("gcp_project", *details.GcpProject)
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
		if details.DnsPropagationWait != nil && *details.DnsPropagationWait != 0 {
			err = d.Set("dns_propagation_wait", common.ConvertNanoSecondsIntoDurationString(*details.DnsPropagationWait))
			if err != nil {
				return err
			}
		}
		if details.DnsTimeout != nil && *details.DnsTimeout != 0 {
			err = d.Set("dns_timeout", common.ConvertNanoSecondsIntoDurationString(*details.DnsTimeout))
			if err != nil {
				return err
			}
		}
		if details.AccountUrl != nil {
			err = d.Set("account_url", *details.AccountUrl)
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

// genericACMECACertificateForState keeps the configured base64 value when it decodes to the PEM the gateway returns,
// because the gateway stores and returns the decoded PEM.
func genericACMECACertificateForState(current, pem string) string {
	if pem == "" {
		return ""
	}
	if current != "" {
		if decoded, err := base64.StdEncoding.DecodeString(current); err == nil && string(decoded) == pem {
			return current
		}
	}
	return base64.StdEncoding.EncodeToString([]byte(pem))
}

// checkGenericACMERemovedSettings fails when an optional setting is removed, because on update the API keeps
// the stored value of an empty setting. A switch away from the dns challenge does clear the DNS settings.
func checkGenericACMERemovedSettings(d *schema.ResourceData) error {
	keys := []string{"acme_ca_certificate"}
	if d.Get("acme_challenge").(string) == "dns" {
		keys = append(keys, "dns_target_creds", "hosted_zone", "dns_zone", "resource_group", "gcp_project",
			"dns_resolvers", "dns_propagation_wait", "dns_timeout")
	}
	for _, key := range keys {
		if _, ok := d.GetOk(key); !ok && d.HasChange(key) {
			return fmt.Errorf("%v cannot be removed from an existing target: set a new value or recreate the target", key)
		}
	}
	return nil
}

func resourceGenericACMETargetUpdate(d *schema.ResourceData, m interface{}) error {
	if err := checkGenericACMERemovedSettings(d); err != nil {
		d.Partial(true) // keep the prior state, nothing was updated
		return err
	}

	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)
	acmeUrl := d.Get("acme_url").(string)
	email := d.Get("email").(string)
	acmeChallenge := d.Get("acme_challenge").(string)
	acmeCaCertificate := d.Get("acme_ca_certificate").(string)
	dnsTargetCreds := d.Get("dns_target_creds").(string)
	hostedZone := d.Get("hosted_zone").(string)
	dnsZone := d.Get("dns_zone").(string)
	resourceGroup := d.Get("resource_group").(string)
	gcpProject := d.Get("gcp_project").(string)
	dnsResolvers := common.ExpandStringList(d.Get("dns_resolvers").([]interface{}))
	dnsSkipPrecheck := d.Get("dns_skip_precheck").(bool)
	dnsPropagationWait := d.Get("dns_propagation_wait").(string)
	dnsTimeout := d.Get("dns_timeout").(string)
	description := d.Get("description").(string)
	key := d.Get("key").(string)
	maxVersions := d.Get("max_versions").(string)
	keepPrevVersion := d.Get("keep_prev_version").(string)
	deleteProtection := d.Get("delete_protection").(string)
	lockOnRead := d.Get("lock_on_read").(string)
	lockTtl := d.Get("lock_ttl").(string)
	rotateOnUnlock := d.Get("rotate_on_unlock").(string)

	body := akeyless_api.TargetUpdateGenericACME{
		Name:  name,
		Token: &token,
	}
	common.GetAkeylessPtr(&body.NewName, name)
	common.GetAkeylessPtr(&body.AcmeUrl, acmeUrl)
	common.GetAkeylessPtr(&body.Email, email)
	common.GetAkeylessPtr(&body.AcmeChallenge, acmeChallenge)
	common.GetAkeylessPtr(&body.AcmeCaCertificate, acmeCaCertificate)
	// A new EAB pair replaces the EAB and resets the ACME account, so send it only when it changes.
	if d.HasChanges("eab_key_id", "eab_hmac_key") {
		common.GetAkeylessPtr(&body.EabKeyId, d.Get("eab_key_id").(string))
		common.GetAkeylessPtr(&body.EabHmacKey, d.Get("eab_hmac_key").(string))
	}
	common.GetAkeylessPtr(&body.DnsTargetCreds, dnsTargetCreds)
	common.GetAkeylessPtr(&body.HostedZone, hostedZone)
	common.GetAkeylessPtr(&body.DnsZone, dnsZone)
	common.GetAkeylessPtr(&body.ResourceGroup, resourceGroup)
	common.GetAkeylessPtr(&body.GcpProject, gcpProject)
	if len(dnsResolvers) > 0 {
		common.GetAkeylessPtr(&body.DnsResolvers, dnsResolvers)
	}
	common.GetAkeylessPtr(&body.DnsSkipPrecheck, dnsSkipPrecheck)
	common.GetAkeylessPtr(&body.DnsPropagationWait, dnsPropagationWait)
	common.GetAkeylessPtr(&body.DnsTimeout, dnsTimeout)
	common.GetAkeylessPtr(&body.Description, description)
	common.GetAkeylessPtr(&body.Key, key)
	common.GetAkeylessPtr(&body.MaxVersions, maxVersions)
	common.GetAkeylessPtr(&body.KeepPrevVersion, keepPrevVersion)
	common.GetAkeylessPtr(&body.DeleteProtection, deleteProtection)
	common.GetAkeylessPtr(&body.LockOnRead, lockOnRead)
	common.GetAkeylessPtr(&body.LockTtl, lockTtl)
	common.GetAkeylessPtr(&body.RotateOnUnlock, rotateOnUnlock)

	_, resp, err := client.TargetUpdateGenericACME(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("failed to update target", resp, err)
	}

	d.SetId(name)

	return nil
}

func resourceGenericACMETargetDelete(d *schema.ResourceData, m interface{}) error {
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

func resourceGenericACMETargetImport(d *schema.ResourceData, m interface{}) ([]*schema.ResourceData, error) {

	id := d.Id()

	err := resourceGenericACMETargetRead(d, m)
	if err != nil {
		return nil, err
	}

	err = d.Set("name", id)
	if err != nil {
		return nil, err
	}

	return []*schema.ResourceData{d}, nil
}
