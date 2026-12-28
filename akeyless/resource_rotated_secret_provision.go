package akeyless

import (
	"context"
	"errors"
	"fmt"
	"strings"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/customdiff"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

const (
	rsProvisionAttr                    = "ssh_key_provisioning"
	rsProvisionKeysAttr                = "provision_keys"
	rsProvisionPublicKeyRemotePathAttr = "public_key_remote_path"
	rsProvisionPrivKeyRemotePathAttr   = "private_key_remote_path"
	rsProvisionOnRotationAttr          = "provision_on_rotation"

	rsProvisionImportErrMsg = "resource-id should be <rotated_secret_name>:<target_name>"
)

func resourceRotatedSecretProvision() *schema.Resource {
	return &schema.Resource{
		Description: "SSH key provisioning association between an SSH key-rotator rotated secret and a target",
		Create:      resourceRotatedSecretProvisionCreate,
		Read:        resourceRotatedSecretProvisionRead,
		Update:      resourceRotatedSecretProvisionUpdate,
		Delete:      resourceRotatedSecretProvisionDelete,
		Importer: &schema.ResourceImporter{
			State: resourceRotatedSecretProvisionImport,
		},
		// Update keeps the stored passphrase when it is empty, so removing it re-creates the association.
		CustomizeDiff: customdiff.ForceNewIfChange("private_key_passphrase", func(_ context.Context, _, newValue, _ interface{}) bool {
			return newValue.(string) == ""
		}),
		Schema: map[string]*schema.Schema{
			"name": {
				Type:             schema.TypeString,
				Required:         true,
				ForceNew:         true,
				Description:      "Rotated secret name",
				DiffSuppressFunc: common.DiffSuppressOnLeadingSlash,
			},
			"target_name": {
				Type:             schema.TypeString,
				Required:         true,
				Description:      "Target name to provision keys to (must differ from the rotation target)",
				DiffSuppressFunc: common.DiffSuppressOnLeadingSlash,
			},
			"provision_keys": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Keys to provision: public-key (default) or private-key (also pushes the public key)",
			},
			"public_key_remote_path": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Remote path for the public key (defaults from the rotated secret)",
			},
			"private_key_remote_path": {
				Type:        schema.TypeString,
				Optional:    true,
				Computed:    true,
				Description: "Remote path for the private key (required when provision-keys is private-key on host targets)",
			},
			"private_key_passphrase": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				Description: "Optional passphrase used to encrypt the private key file on the remote host. Removing it re-creates the association",
			},
			"provision_on_rotation": {
				Type:        schema.TypeBool,
				Optional:    true,
				Computed:    true,
				Description: "When true, provision keys to this target after a successful key rotation. Only supported for rotator type key-rotator. Defaults to true. Set false to turn it off.",
			},
			"association_id": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "The provisioning association ID",
			},
		},
	}
}

func resourceRotatedSecretProvisionCreate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()
	name := d.Get("name").(string)
	targetName := d.Get("target_name").(string)
	provisionKeys := d.Get("provision_keys").(string)
	publicKeyRemotePath := d.Get("public_key_remote_path").(string)
	privateKeyRemotePath := d.Get("private_key_remote_path").(string)
	privateKeyPassphrase := d.Get("private_key_passphrase").(string)

	body := akeyless_api.RotatedSecretProvisionCreate{
		Name:       name,
		TargetName: targetName,
		Token:      &token,
	}
	if provisionKeys != "" {
		common.GetAkeylessPtr(&body.ProvisionKeys, provisionKeys)
	}
	if publicKeyRemotePath != "" {
		common.GetAkeylessPtr(&body.PublicKeyRemotePath, publicKeyRemotePath)
	}
	if privateKeyRemotePath != "" {
		common.GetAkeylessPtr(&body.PrivateKeyRemotePath, privateKeyRemotePath)
	}
	if privateKeyPassphrase != "" {
		common.GetAkeylessPtr(&body.PrivateKeyPassphrase, privateKeyPassphrase)
	}
	rawConfig := d.GetRawConfig()
	if rawConfig.IsKnown() && !rawConfig.IsNull() {
		if raw := rawConfig.GetAttr("provision_on_rotation"); raw.IsKnown() && !raw.IsNull() {
			common.GetAkeylessPtr(&body.ProvisionOnRotation, raw.True())
		}
	}

	out, resp, err := client.RotatedSecretProvisionCreate(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't create rotated secret provisioning association", resp, err)
	}

	d.SetId(buildRotatedSecretProvisionId(name, targetName))

	return d.Set("association_id", out.GetAssociationId())
}

func resourceRotatedSecretProvisionRead(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()

	name, targetName, err := parseRotatedSecretProvisionId(d.Id())
	if err != nil {
		return err
	}

	body := akeyless_api.DescribeItem{
		Name:  name,
		Token: &token,
	}

	itemOut, res, err := client.DescribeItem(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleReadError(d, "can't describe rotated secret", res, err)
	}

	assoc := findRotatedSecretProvisionAssoc(itemOut.ItemTargetsAssoc, targetName)
	if assoc == nil {
		// The resource was deleted outside of the current Terraform workspace, so invalidate this resource
		d.SetId("")
		return nil
	}

	if itemOut.ItemName != nil {
		err = common.SetDataByPrefixSlash(d, "name", *itemOut.ItemName, d.Get("name").(string))
		if err != nil {
			return err
		}
	}
	if assoc.TargetName != nil {
		err = common.SetDataByPrefixSlash(d, "target_name", *assoc.TargetName, d.Get("target_name").(string))
		if err != nil {
			return err
		}
	}
	if assoc.AssocId != nil {
		err = d.Set("association_id", *assoc.AssocId)
		if err != nil {
			return err
		}
	}

	attrs := map[string]string{}
	if assoc.Attributes != nil {
		attrs = *assoc.Attributes
	}
	err = d.Set("provision_keys", attrs[rsProvisionKeysAttr])
	if err != nil {
		return err
	}
	err = d.Set("public_key_remote_path", attrs[rsProvisionPublicKeyRemotePathAttr])
	if err != nil {
		return err
	}
	err = d.Set("private_key_remote_path", attrs[rsProvisionPrivKeyRemotePathAttr])
	if err != nil {
		return err
	}
	err = d.Set("provision_on_rotation", attrs[rsProvisionOnRotationAttr] == "true")
	if err != nil {
		return err
	}

	return nil
}

func resourceRotatedSecretProvisionUpdate(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()

	name := d.Get("name").(string)
	oldTarget, newTarget := d.GetChange("target_name")

	// Update merges: an empty value keeps the current one.
	body := akeyless_api.RotatedSecretProvisionUpdate{
		Name:       name,
		TargetName: oldTarget.(string),
		Token:      &token,
	}
	if d.HasChange("target_name") {
		common.GetAkeylessPtr(&body.NewTargetName, newTarget.(string))
	}
	if d.HasChange("provision_keys") {
		common.GetAkeylessPtr(&body.ProvisionKeys, d.Get("provision_keys").(string))
	}
	if d.HasChange("public_key_remote_path") {
		common.GetAkeylessPtr(&body.PublicKeyRemotePath, d.Get("public_key_remote_path").(string))
	}
	if d.HasChange("private_key_remote_path") {
		common.GetAkeylessPtr(&body.PrivateKeyRemotePath, d.Get("private_key_remote_path").(string))
	}
	if d.HasChange("private_key_passphrase") {
		common.GetAkeylessPtr(&body.PrivateKeyPassphrase, d.Get("private_key_passphrase").(string))
	}
	if d.HasChange("provision_on_rotation") {
		common.GetAkeylessPtr(&body.ProvisionOnRotation, d.Get("provision_on_rotation").(bool))
	}

	out, resp, err := client.RotatedSecretProvisionUpdate(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't update rotated secret provisioning association", resp, err)
	}

	targetName := newTarget.(string)
	if out.GetTargetName() != "" {
		targetName = out.GetTargetName()
	}
	d.SetId(buildRotatedSecretProvisionId(name, targetName))

	return d.Set("association_id", out.GetAssociationId())
}

func resourceRotatedSecretProvisionDelete(d *schema.ResourceData, m interface{}) error {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()

	name, targetName, err := parseRotatedSecretProvisionId(d.Id())
	if err != nil {
		return err
	}

	body := akeyless_api.RotatedSecretProvisionDelete{
		Name:       name,
		TargetName: targetName,
		Token:      &token,
	}

	_, resp, err := client.RotatedSecretProvisionDelete(ctx).Body(body).Execute()
	if err != nil {
		return common.HandleError("can't delete rotated secret provisioning association", resp, err)
	}

	return nil
}

func resourceRotatedSecretProvisionImport(d *schema.ResourceData, m interface{}) ([]*schema.ResourceData, error) {
	id := d.Id()

	name, targetName, err := parseRotatedSecretProvisionId(id)
	if err != nil {
		return nil, err
	}

	err = d.Set("name", name)
	if err != nil {
		return nil, err
	}
	err = d.Set("target_name", targetName)
	if err != nil {
		return nil, err
	}
	d.SetId(buildRotatedSecretProvisionId(name, targetName))

	err = resourceRotatedSecretProvisionRead(d, m)
	if err != nil {
		return nil, err
	}
	if d.Id() == "" {
		return nil, fmt.Errorf("provisioning association %v was not found", id)
	}

	return []*schema.ResourceData{d}, nil
}

// buildRotatedSecretProvisionId returns the ID with a leading slash on both
// names, so the ID is the same whether the names were given with or without it.
func buildRotatedSecretProvisionId(name, targetName string) string {
	return common.EnsureLeadingSlash(name) + ":" + common.EnsureLeadingSlash(targetName)
}

func parseRotatedSecretProvisionId(id string) (string, string, error) {
	name, targetName, ok := strings.Cut(id, ":")
	if !ok || name == "" || targetName == "" {
		return "", "", errors.New(rsProvisionImportErrMsg)
	}
	return name, targetName, nil
}

// findRotatedSecretProvisionAssoc returns the SSH key provisioning association
// of the target, or nil. The rotation target and SRA associations are skipped.
func findRotatedSecretProvisionAssoc(assocs []akeyless_api.ItemTargetAssociation, targetName string) *akeyless_api.ItemTargetAssociation {
	want := common.EnsureLeadingSlash(targetName)
	for i := range assocs {
		assoc := &assocs[i]
		if assoc.Attributes == nil || (*assoc.Attributes)[rsProvisionAttr] != "true" {
			continue
		}
		if assoc.TargetName != nil && common.EnsureLeadingSlash(*assoc.TargetName) == want {
			return assoc
		}
	}
	return nil
}
