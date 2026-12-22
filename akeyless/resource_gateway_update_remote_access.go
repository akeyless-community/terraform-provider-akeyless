// generated file
package akeyless

import (
	"context"
	"strconv"
	"strings"

	"github.com/google/uuid"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func resourceGatewayUpdateRemoteAccess() *schema.Resource {
	return &schema.Resource{
		Description:   "Remote access config",
		Create:        resourceGatewayUpdateRemoteAccessUpdate,
		Read:          resourceGatewayUpdateRemoteAccessRead,
		Update:        resourceGatewayUpdateRemoteAccessUpdate,
		DeleteContext: resourceGatewayUpdateRemoteAccessDelete,
		Importer: &schema.ResourceImporter{
			State: resourceGatewayUpdateRemoteAccessImport,
		},
		Schema: map[string]*schema.Schema{
			"allowed_ssh_url": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Specify a valid SSH-URL to tunnel to SSH session",
				Default:     "use-existing",
			},
			"allowed_urls": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "List of valid URLs to redirect from the Portal back to the remote access server (in a comma-delimited list)",
				Default:     "use-existing",
			},
			"default_session_ttl_minutes": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Default session TTL in minutes",
				Default:     "use-existing",
			},
			"legacy_ssh_algorithm": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Signs SSH certificates using legacy ssh-rsa-cert-01@openssh.com signing algorithm [true/false]",
			},
			"rdp_target_configuration": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Specify the usernameSubClaim that exists inside the IDP JWT, e.g. email",
				Default:     "use-existing",
			},
			"ssh_target_configuration": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Specify the usernameSubClaim that exists inside the IDP JWT, e.g. email",
				Default:     "use-existing",
			},
			"kexalgs": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Decide which algorithm will be used as part of the SSH initial hand-shake process",
				Default:     "use-existing",
			},
			"hide_session_recording": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Specifies whether to show/hide if the session is currently recorded [true/false]",
			},
			"keyboard_layout": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Enable support for additional keyboard layouts",
				Default:     "use-existing",
			},
			"allow_agent_forwarding": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow SSH agent forwarding through the bastion, so a session can hop on to further hosts [true/false]",
			},
			"allow_port_forwarding": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow SSH port forwarding through the bastion [true/false]",
			},
			"capture_keystrokes": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Record every keystroke exactly as entered in SSH session logs, including input typed at hidden prompts such as password prompts [true/false]",
			},
			"capture_output": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Include the target's terminal output in SSH session logs. When set to false, only executed commands are recorded [true/false]",
			},
			"mask_secrets": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Redact values that match known secret formats in SSH session logs, replacing them with [masked] [true/false]",
			},
			"mask_patterns": {
				Type:        schema.TypeSet,
				Optional:    true,
				Description: "Additional RE2 regular expressions for redacting values from SSH session logs. Remove all patterns to clear the custom patterns",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"allowed_access_ids": {
				Type:        schema.TypeSet,
				Optional:    true,
				Description: "Access IDs allowed to open Remote Access sessions. When the list is not empty, only the listed access IDs can connect. Remove all access IDs to clear the list",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"blocked_access_ids": {
				Type:        schema.TypeSet,
				Optional:    true,
				Description: "Access IDs refused Remote Access sessions, even when allowed. Remove all access IDs to clear the list",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
		},
	}
}

func resourceGatewayUpdateRemoteAccessRead(d *schema.ResourceData, m interface{}) error {
	rOut, err := getGwRemoteAccessConfig(m)
	if err != nil {
		return err
	}

	globalConfig := rOut.Global
	if globalConfig != nil {
		if globalConfig.AllowedSshUrl != nil && d.Get("allowed_ssh_url").(string) != common.UseExisting {
			err = d.Set("allowed_ssh_url", *globalConfig.AllowedSshUrl)
			if err != nil {
				return err
			}
		}
		if globalConfig.AllowedBastionUrls != nil && d.Get("allowed_urls").(string) != common.UseExisting {
			err = d.Set("allowed_urls", strings.Join(globalConfig.AllowedBastionUrls, ","))
			if err != nil {
				return err
			}
		}
		if globalConfig.DefaultSessionTtlMinutes != nil && d.Get("default_session_ttl_minutes").(string) != common.UseExisting {
			err = d.Set("default_session_ttl_minutes", strconv.FormatInt(*globalConfig.DefaultSessionTtlMinutes, 10))
			if err != nil {
				return err
			}
		}
		if globalConfig.LegacySigningAlg != nil && d.Get("legacy_ssh_algorithm") != "" {
			err = d.Set("legacy_ssh_algorithm", strconv.FormatBool(*globalConfig.LegacySigningAlg))
			if err != nil {
				return err
			}
		}
		if globalConfig.RdpUsernameSubClaim != nil && d.Get("rdp_target_configuration").(string) != common.UseExisting {
			err = d.Set("rdp_target_configuration", *globalConfig.RdpUsernameSubClaim)
			if err != nil {
				return err
			}
		}
		if globalConfig.SshUsernameSubClaim != nil && d.Get("ssh_target_configuration").(string) != common.UseExisting {
			err = d.Set("ssh_target_configuration", *globalConfig.SshUsernameSubClaim)
			if err != nil {
				return err
			}
		}
		if globalConfig.AllowedAccessIds != nil && d.Get("allowed_access_ids").(*schema.Set).Len() > 0 {
			err = d.Set("allowed_access_ids", globalConfig.AllowedAccessIds)
			if err != nil {
				return err
			}
		}
		if globalConfig.BlockedAccessIds != nil && d.Get("blocked_access_ids").(*schema.Set).Len() > 0 {
			err = d.Set("blocked_access_ids", globalConfig.BlockedAccessIds)
			if err != nil {
				return err
			}
		}
	}

	if rOut.SshBastion != nil {
		if rOut.SshBastion.Kexalgs != nil && d.Get("kexalgs").(string) != common.UseExisting {
			err = d.Set("kexalgs", *rOut.SshBastion.Kexalgs)
			if err != nil {
				return err
			}
		}
		if rOut.SshBastion.HideSessionRecording != nil && d.Get("hide_session_recording") != "" {
			err = d.Set("hide_session_recording", strconv.FormatBool(*rOut.SshBastion.HideSessionRecording))
			if err != nil {
				return err
			}
		}
		if rOut.SshBastion.AllowAgentForwarding != nil && d.Get("allow_agent_forwarding") != "" {
			err = d.Set("allow_agent_forwarding", strconv.FormatBool(*rOut.SshBastion.AllowAgentForwarding))
			if err != nil {
				return err
			}
		}
		if rOut.SshBastion.AllowPortForwarding != nil && d.Get("allow_port_forwarding") != "" {
			err = d.Set("allow_port_forwarding", strconv.FormatBool(*rOut.SshBastion.AllowPortForwarding))
			if err != nil {
				return err
			}
		}
		if rOut.SshBastion.CaptureKeystrokes != nil && d.Get("capture_keystrokes") != "" {
			err = d.Set("capture_keystrokes", strconv.FormatBool(*rOut.SshBastion.CaptureKeystrokes))
			if err != nil {
				return err
			}
		}
		if rOut.SshBastion.CaptureOutput != nil && d.Get("capture_output") != "" {
			err = d.Set("capture_output", strconv.FormatBool(*rOut.SshBastion.CaptureOutput))
			if err != nil {
				return err
			}
		}
		if rOut.SshBastion.MaskSecrets != nil && d.Get("mask_secrets") != "" {
			err = d.Set("mask_secrets", strconv.FormatBool(*rOut.SshBastion.MaskSecrets))
			if err != nil {
				return err
			}
		}
		if rOut.SshBastion.MaskPatterns != nil && d.Get("mask_patterns").(*schema.Set).Len() > 0 {
			err = d.Set("mask_patterns", rOut.SshBastion.MaskPatterns)
			if err != nil {
				return err
			}
		}

	}

	if rOut.WebBastion != nil {
		webBastion := rOut.WebBastion
		if webBastion.Guacamole != nil {
			guacamole := webBastion.Guacamole
			if guacamole.KeyboardLayout != nil && d.Get("keyboard_layout").(string) != common.UseExisting {
				err = d.Set("keyboard_layout", *rOut.WebBastion.Guacamole.KeyboardLayout)
				if err != nil {
					return err
				}
			}
		}
	}

	d.SetId(*rOut.ClusterId)

	return nil
}

func resourceGatewayUpdateRemoteAccessUpdate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	allowedSshUrl := d.Get("allowed_ssh_url").(string)
	allowedUrls := d.Get("allowed_urls").(string)
	defaultSessionTtlMinutes := d.Get("default_session_ttl_minutes").(string)
	legacySshAlgorithm := d.Get("legacy_ssh_algorithm").(string)
	rdpTargetConfiguration := d.Get("rdp_target_configuration").(string)
	sshTargetConfiguration := d.Get("ssh_target_configuration").(string)
	kexalgs := d.Get("kexalgs").(string)
	hideSessionRecording := d.Get("hide_session_recording").(string)
	keyboardLayout := d.Get("keyboard_layout").(string)
	allowAgentForwarding := d.Get("allow_agent_forwarding").(string)
	allowPortForwarding := d.Get("allow_port_forwarding").(string)
	captureKeystrokes := d.Get("capture_keystrokes").(string)
	captureOutput := d.Get("capture_output").(string)
	maskSecrets := d.Get("mask_secrets").(string)

	body := akeyless_api.GatewayUpdateRemoteAccess{
		Token: &token,
	}
	common.GetAkeylessPtr(&body.AllowedSshUrl, allowedSshUrl)
	common.GetAkeylessPtr(&body.AllowedUrls, allowedUrls)
	common.GetAkeylessPtr(&body.DefaultSessionTtlMinutes, defaultSessionTtlMinutes)
	common.GetAkeylessPtr(&body.LegacySshAlgorithm, legacySshAlgorithm)
	common.GetAkeylessPtr(&body.RdpTargetConfiguration, rdpTargetConfiguration)
	common.GetAkeylessPtr(&body.SshTargetConfiguration, sshTargetConfiguration)
	common.GetAkeylessPtr(&body.Kexalgs, kexalgs)
	common.GetAkeylessPtr(&body.HideSessionRecording, hideSessionRecording)
	common.GetAkeylessPtr(&body.KeyboardLayout, keyboardLayout)
	common.GetAkeylessPtr(&body.AllowAgentForwarding, allowAgentForwarding)
	common.GetAkeylessPtr(&body.AllowPortForwarding, allowPortForwarding)
	common.GetAkeylessPtr(&body.CaptureKeystrokes, captureKeystrokes)
	common.GetAkeylessPtr(&body.CaptureOutput, captureOutput)
	common.GetAkeylessPtr(&body.MaskSecrets, maskSecrets)

	// an omitted list keeps the stored list, so a list is sent only when it changed.
	// an empty value clears the stored list.
	if d.HasChange("mask_patterns") {
		common.GetAkeylessPtr(&body.MaskPatterns, getRemoteAccessListForUpdate(d, "mask_patterns"))
	}
	if d.HasChange("allowed_access_ids") {
		common.GetAkeylessPtr(&body.AllowedAccessIds, getRemoteAccessListForUpdate(d, "allowed_access_ids"))
	}
	if d.HasChange("blocked_access_ids") {
		common.GetAkeylessPtr(&body.BlockedAccessIds, getRemoteAccessListForUpdate(d, "blocked_access_ids"))
	}

	_, resp, err := client.GatewayUpdateRemoteAccess(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't update remote access config", resp, err)
	}

	if d.Id() == "" {
		id := uuid.New().String()
		d.SetId(id)
	}

	return nil
}

func resourceGatewayUpdateRemoteAccessDelete(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {

	return diag.Diagnostics{common.WarningDiagnostics("Destroying the Gateway configuration is not supported. To make changes, please update the configuration explicitly using the update endpoint or delete the Gateway cluster manually.")}
}

func resourceGatewayUpdateRemoteAccessImport(d *schema.ResourceData, m interface{}) ([]*schema.ResourceData, error) {
	// import here is not using read function as bool params strings have no default value therefore
	// they will be set to empty string and won't be read in read function
	rOut, err := getGwRemoteAccessConfig(m)
	if err != nil {
		return nil, err
	}

	globalConfig := rOut.Global
	if globalConfig != nil {
		if globalConfig.AllowedSshUrl != nil {
			err = d.Set("allowed_ssh_url", *globalConfig.AllowedSshUrl)
			if err != nil {
				return nil, err
			}
		}
		if globalConfig.AllowedBastionUrls != nil {
			err = d.Set("allowed_urls", strings.Join(globalConfig.AllowedBastionUrls, ","))
			if err != nil {
				return nil, err
			}
		}
		if globalConfig.DefaultSessionTtlMinutes != nil {
			err = d.Set("default_session_ttl_minutes", strconv.FormatInt(*globalConfig.DefaultSessionTtlMinutes, 10))
			if err != nil {
				return nil, err
			}
		}
		if globalConfig.LegacySigningAlg != nil {
			err = d.Set("legacy_ssh_algorithm", strconv.FormatBool(*globalConfig.LegacySigningAlg))
			if err != nil {
				return nil, err
			}
		}
		if globalConfig.RdpUsernameSubClaim != nil {
			err = d.Set("rdp_target_configuration", *globalConfig.RdpUsernameSubClaim)
			if err != nil {
				return nil, err
			}
		}
		if globalConfig.SshUsernameSubClaim != nil {
			err = d.Set("ssh_target_configuration", *globalConfig.SshUsernameSubClaim)
			if err != nil {
				return nil, err
			}
		}
		if globalConfig.AllowedAccessIds != nil {
			err = d.Set("allowed_access_ids", globalConfig.AllowedAccessIds)
			if err != nil {
				return nil, err
			}
		}
		if globalConfig.BlockedAccessIds != nil {
			err = d.Set("blocked_access_ids", globalConfig.BlockedAccessIds)
			if err != nil {
				return nil, err
			}
		}
	}

	if rOut.SshBastion != nil {
		if rOut.SshBastion.Kexalgs != nil {
			err = d.Set("kexalgs", *rOut.SshBastion.Kexalgs)
			if err != nil {
				return nil, err
			}
		}
		if rOut.SshBastion.HideSessionRecording != nil {
			err = d.Set("hide_session_recording", strconv.FormatBool(*rOut.SshBastion.HideSessionRecording))
			if err != nil {
				return nil, err
			}
		}
		if rOut.SshBastion.AllowAgentForwarding != nil {
			err = d.Set("allow_agent_forwarding", strconv.FormatBool(*rOut.SshBastion.AllowAgentForwarding))
			if err != nil {
				return nil, err
			}
		}
		if rOut.SshBastion.AllowPortForwarding != nil {
			err = d.Set("allow_port_forwarding", strconv.FormatBool(*rOut.SshBastion.AllowPortForwarding))
			if err != nil {
				return nil, err
			}
		}
		if rOut.SshBastion.CaptureKeystrokes != nil {
			err = d.Set("capture_keystrokes", strconv.FormatBool(*rOut.SshBastion.CaptureKeystrokes))
			if err != nil {
				return nil, err
			}
		}
		if rOut.SshBastion.CaptureOutput != nil {
			err = d.Set("capture_output", strconv.FormatBool(*rOut.SshBastion.CaptureOutput))
			if err != nil {
				return nil, err
			}
		}
		if rOut.SshBastion.MaskSecrets != nil {
			err = d.Set("mask_secrets", strconv.FormatBool(*rOut.SshBastion.MaskSecrets))
			if err != nil {
				return nil, err
			}
		}
		if rOut.SshBastion.MaskPatterns != nil {
			err = d.Set("mask_patterns", rOut.SshBastion.MaskPatterns)
			if err != nil {
				return nil, err
			}
		}

	}

	if rOut.WebBastion != nil {
		webBastion := rOut.WebBastion
		if webBastion.Guacamole != nil {
			guacamole := webBastion.Guacamole
			if guacamole.KeyboardLayout != nil {
				err = d.Set("keyboard_layout", *rOut.WebBastion.Guacamole.KeyboardLayout)
				if err != nil {
					return nil, err
				}
			}
		}
	}

	d.SetId(*rOut.ClusterId)

	return []*schema.ResourceData{d}, nil
}

// getRemoteAccessListForUpdate returns the list to send on update. An empty list is sent as one
// blank entry, which the gateway drops, so the stored list is cleared.
func getRemoteAccessListForUpdate(d *schema.ResourceData, key string) []string {
	list := common.ExpandStringList(d.Get(key).(*schema.Set).List())
	if len(list) == 0 {
		return []string{""}
	}
	return list
}

func getGwRemoteAccessConfig(m interface{}) (*akeyless_api.BastionConfigReplyObj, error) {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()

	body := akeyless_api.GatewayGetRemoteAccess{
		Token: &token,
	}

	rOut, resp, err := client.GatewayGetRemoteAccess(ctx).Body(body).Execute()
	if err != nil {
		return nil, common.HandleError("can't get remote access config", resp, err)
	}
	return rOut, nil
}
