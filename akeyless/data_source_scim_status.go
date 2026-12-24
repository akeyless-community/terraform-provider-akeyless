package akeyless

import (
	"context"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func dataSourceScimStatus() *schema.Resource {
	return &schema.Resource{
		Description: "Returns the SCIM provisioning status of a SAML or OIDC auth method",
		Read:        dataSourceScimStatusRead,
		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "SAML or OIDC auth method name",
			},
			"enabled": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Whether SCIM provisioning is enabled on the auth method",
			},
			"connected": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "True when SCIM is enabled and the identity provider made a successful write recently",
			},
			"degraded": {
				Type:        schema.TypeBool,
				Computed:    true,
				Description: "Degraded is true when live-token revocation is not active, so deactivation only denies new logins.",
			},
			"bearer_access_id": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The access ID of the SCIM bearer token",
			},
			"endpoint": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Where the identity provider reaches the SCIM server: public (Akeyless public gateway) or private (a gateway the customer runs)",
			},
			"gateway_url": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The gateway URL that serves the SCIM endpoint",
			},
			"base_url": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The SCIM base URL",
			},
			"active_identities": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of active identities",
			},
			"inactive_identities": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of inactive identities",
			},
			"groups": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Number of groups",
			},
			"last_write_ts": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Time of the last SCIM write",
			},
			"last_write_action": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Action of the last SCIM write",
			},
			"last_write_status": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Status of the last SCIM write",
			},
		},
	}
}

func dataSourceScimStatusRead(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	name := d.Get("name").(string)

	ctx := context.Background()
	body := akeyless_api.GetScimStatus{
		Name:  name,
		Token: &token,
	}

	rOut, res, err := client.GetScimStatus(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleReadError(d, "can't get SCIM status", res, err)
	}

	if err := d.Set("enabled", rOut.GetEnabled()); err != nil {
		return err
	}
	if err := d.Set("connected", rOut.GetConnected()); err != nil {
		return err
	}
	if err := d.Set("degraded", rOut.GetDegraded()); err != nil {
		return err
	}
	if err := d.Set("bearer_access_id", rOut.GetBearerAccessId()); err != nil {
		return err
	}
	if err := d.Set("endpoint", rOut.GetEndpoint()); err != nil {
		return err
	}
	if err := d.Set("gateway_url", rOut.GetGatewayUrl()); err != nil {
		return err
	}
	if err := d.Set("base_url", rOut.GetBaseUrl()); err != nil {
		return err
	}
	if err := d.Set("active_identities", rOut.GetActiveIdentities()); err != nil {
		return err
	}
	if err := d.Set("inactive_identities", rOut.GetInactiveIdentities()); err != nil {
		return err
	}
	if err := d.Set("groups", rOut.GetGroups()); err != nil {
		return err
	}
	if rOut.LastWriteTs != nil {
		if err := d.Set("last_write_ts", rOut.LastWriteTs.String()); err != nil {
			return err
		}
	}
	if err := d.Set("last_write_action", rOut.GetLastWriteAction()); err != nil {
		return err
	}
	if err := d.Set("last_write_status", rOut.GetLastWriteStatus()); err != nil {
		return err
	}

	d.SetId(name)

	return nil
}
