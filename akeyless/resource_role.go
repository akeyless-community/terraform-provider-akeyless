package akeyless

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/hashicorp/terraform-plugin-log/tflog"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func resourceRole() *schema.Resource {
	return &schema.Resource{
		Description:   "Role Resource",
		CreateContext: resourceRoleCreate,
		ReadContext:   resourceRoleRead,
		UpdateContext: resourceRoleUpdate,
		DeleteContext: resourceRoleDelete,
		Importer: &schema.ResourceImporter{
			State: resourceRoleImport,
		},
		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Role name",
			},
			"description": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Description of the object",
			},
			"assoc_auth_method": {
				Type:        schema.TypeSet,
				Optional:    true,
				Description: "Create an association between role and auth method",
				Deprecated:  "please use resource 'akeyless_associate_role_auth_method'",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"am_name": {
							Type:        schema.TypeString,
							Required:    true,
							Description: "The auth method to associate",
						},
						"sub_claims": {
							Type:        schema.TypeMap,
							Optional:    true,
							Description: "key/val of sub claims, e.g group=admins,developers",
							Elem:        &schema.Schema{Type: schema.TypeString},
						},
						"case_sensitive": {
							Type:        schema.TypeString,
							Optional:    true,
							Description: "Treat sub claims as case-sensitive",
							Default:     "true",
						},
						"access_id": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "The access ID of the auth method",
						},
						"assoc_id": {
							Type:        schema.TypeString,
							Computed:    true,
							Description: "The association ID",
						},
					},
				},
			},
			"rules": {
				Type:        schema.TypeSet,
				Optional:    true,
				Description: "Set a rule to a role",
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"capability": {
							Type:        schema.TypeSet,
							Required:    true,
							Description: "List of the approved/denied capabilities in the path options: [read, create, update, delete, list, deny] for sra-rule type: [allow_access, request_access, justify_access_only, approval_authority, upload_files, download_files] for ara-rule type: [allow_access]",
							Elem:        &schema.Schema{Type: schema.TypeString},
						},
						"path": {
							Type:        schema.TypeString,
							Required:    true,
							Description: "The path the rule refers to",
						},
						"rule_type": {
							Type:        schema.TypeString,
							Optional:    true,
							Description: "item-rule, target-rule, role-rule, auth-method-rule, sra-rule, ara-rule",
							Default:     "item-rule",
						},
					},
				},
				Set: rulesHashFunction,
			},
			"restricted_rules": {
				Type:     schema.TypeSet,
				Computed: true,
				Elem: &schema.Resource{
					Schema: map[string]*schema.Schema{
						"capability": {
							Type:     schema.TypeSet,
							Computed: true,
							Elem:     &schema.Schema{Type: schema.TypeString},
						},
						"path": {
							Type:     schema.TypeString,
							Computed: true,
						},
						"rule_type": {
							Type:     schema.TypeString,
							Computed: true,
						},
					},
				},
			},
			"audit_access": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow this role to view audit logs. Currently only 'none', 'own', 'scoped' and 'all' values are supported, allowing associated auth methods to view audit logs produced by the same auth methods.",
			},
			"analytics_access": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow this role to view analytics. Currently only 'none', 'own' and 'all' values are supported, allowing associated auth methods to view reports produced by the same auth methods.",
			},
			"gw_analytics_access": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow this role to view gw analytics. Currently only 'none', 'scoped', 'all' values are supported, allowing associated auth methods to view reports produced by the same auth methods.",
			},
			"sra_reports_access": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow this role to view SRA Clusters. Currently only 'none', 'scoped', 'all' values are supported.",
			},
			"ara_reports_access": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow this role to view the Agentic Runtime Authority Dashboard. Currently only 'none', 'scoped', 'all' values are supported.",
			},
			"usage_reports_access": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow this role to view Usage Report. Currently only 'none' and 'all' values are supported.",
			},
			"event_center_access": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow this role to view Event Center. Currently only 'none', 'scoped' and 'all' values are supported.",
			},
			"event_forwarders_access": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow this role to manage Event Forwarders. Currently only 'none' and 'all' values are supported.",
			},
			"event_forwarders_name": {
				Type:        schema.TypeSet,
				Optional:    true,
				Description: "Allow this role to manage the following Event Forwarders.",
				Elem:        &schema.Schema{Type: schema.TypeString},
			},
			"reverse_rbac_access": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow this role to view Reverse RBAC. Supported values: 'scoped', 'all'.",
			},
			"isi_access": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow this role to access Identity & Secrets Intelligence. Currently only 'none', 'scoped' and 'all' values are supported.",
			},
			"unlock_secrets": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow this role to force-unlock locked secrets. Currently only 'none', 'scoped' and 'all' values are supported.",
			},
			"approve_access_request": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Allow this role to approve Access Requests for items. Currently only 'none', 'scoped' and 'all' values are supported.",
			},
			"delete_protection": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Protection from accidental deletion of this object [true/false]",
				Default:     "false",
			},
		},
	}
}

// rulesHashFunction is used to generate a unique hash for a set of rules where leading slash is ensured for path.
func rulesHashFunction(v interface{}) int {
	m, ok := v.(map[string]interface{})
	if !ok {
		return 0
	}

	normalizedPath := common.EnsureLeadingSlash(m["path"].(string))
	ruleType := m["rule_type"].(string)

	capabilities := getCapability(m["capability"])
	sort.Strings(capabilities)

	hashString := fmt.Sprintf("%s-%s-%s",
		normalizedPath,
		ruleType,
		strings.Join(capabilities, ","),
	)

	return schema.HashString(hashString)
}

func resourceRoleCreate(ctx context.Context, d *schema.ResourceData, m interface{}) (ret diag.Diagnostics) {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token
	warn := diag.Diagnostics{}
	ok := true

	name := d.Get("name").(string)
	description := d.Get("description").(string)
	auditAccess := d.Get("audit_access").(string)
	analyticsAccess := d.Get("analytics_access").(string)
	gwAnalyticsAccess := d.Get("gw_analytics_access").(string)
	sraReportsAccess := d.Get("sra_reports_access").(string)
	araReportsAccess := d.Get("ara_reports_access").(string)
	usageReportsAccess := d.Get("usage_reports_access").(string)
	eventCenterAccess := d.Get("event_center_access").(string)
	eventForwardersAccess := d.Get("event_forwarders_access").(string)
	eventForwardersNameSet := d.Get("event_forwarders_name").(*schema.Set)
	eventForwardersName := common.ExpandStringList(eventForwardersNameSet.List())
	reverseRbacAccess := d.Get("reverse_rbac_access").(string)
	isiAccess := d.Get("isi_access").(string)
	unlockSecrets := d.Get("unlock_secrets").(string)
	approveAccessRequest := d.Get("approve_access_request").(string)
	deleteProtection := d.Get("delete_protection").(string)

	body := akeyless_api.CreateRole{
		Name:  name,
		Token: &token,
	}
	common.GetAkeylessPtr(&body.Description, description)
	common.GetAkeylessPtr(&body.AuditAccess, auditAccess)
	common.GetAkeylessPtr(&body.AnalyticsAccess, analyticsAccess)
	common.GetAkeylessPtr(&body.GwAnalyticsAccess, gwAnalyticsAccess)
	common.GetAkeylessPtr(&body.SraReportsAccess, sraReportsAccess)
	common.GetAkeylessPtr(&body.AraReportsAccess, araReportsAccess)
	common.GetAkeylessPtr(&body.UsageReportsAccess, usageReportsAccess)
	common.GetAkeylessPtr(&body.EventCenterAccess, eventCenterAccess)
	common.GetAkeylessPtr(&body.EventForwardersAccess, eventForwardersAccess)
	if len(eventForwardersName) > 0 {
		body.EventForwardersName = eventForwardersName
	}
	common.GetAkeylessPtr(&body.ReverseRbacAccess, reverseRbacAccess)
	common.GetAkeylessPtr(&body.IsiAccess, isiAccess)
	common.GetAkeylessPtr(&body.UnlockSecrets, unlockSecrets)
	common.GetAkeylessPtr(&body.ApproveAccessRequest, approveAccessRequest)
	common.GetAkeylessPtr(&body.DeleteProtection, deleteProtection)

	_, resp, err := client.CreateRole(ctx).Body(body).Execute()
	if err != nil {
		return common.DiagnosticsFromErr(common.HandleError("can't create role", resp, err))
	}
	defer func() {
		if ok {
			return
		}
		// The role exists, but the id is set only on success, and the delete
		// reads the name from the id.
		d.SetId(name)
		if errInner := resourceRoleDelete(ctx, d, m); errInner.HasError() {
			// Keep the id so Terraform tracks the role as tainted and replaces it.
			ret = diag.Diagnostics{common.ErrorDiagnostics(fmt.Sprintf("fatal error: role created with errors and failed to be deleted: %v. delete error: %v", err, errInner))}
			return
		}
		d.SetId("")
	}()

	// rules that created by admin of this account, and can't be removed (usually "deny" rules).
	err = initRestrictedRules(d, name, m)
	if err != nil {
		ok = false
		return common.DiagnosticsFromErr(err)
	}

	assocsSet := d.Get("assoc_auth_method").(*schema.Set)
	assocAuthMethod := assocsSet.List()
	err, ok = addRoleAssocs(ctx, name, assocAuthMethod, m)
	if !ok {
		return common.DiagnosticsFromErr(err)
	}

	rulesSet := d.Get("rules").(*schema.Set)
	roleRules := rulesSet.List()
	err, ok = addRoleRules(ctx, name, roleRules, m)
	if !ok {
		return common.DiagnosticsFromErr(err)
	}

	d.SetId(name)

	return warn
}

func extractRestrictedRules(d *schema.ResourceData) []map[string]any {

	restrictedRules := make([]map[string]any, 0)

	restrictedRulesSet := d.Get("restricted_rules").(*schema.Set)
	restrictedRulesI := restrictedRulesSet.List()

	for _, restrictedRuleI := range restrictedRulesI {
		rule := restrictedRuleI.(map[string]any)
		restrictedRules = append(restrictedRules, rule)
	}

	return restrictedRules
}

func setRestrictedRules(d *schema.ResourceData, restrictedRules []map[string]any) error {
	rulesList := make([]interface{}, 0)
	for _, rule := range restrictedRules {
		rulesList = append(rulesList, rule)
	}
	return d.Set("restricted_rules", rulesList)
}

func initRestrictedRules(d *schema.ResourceData, name string, m any) error {

	var restrictedRules []map[string]any

	role, err := getRole(d, name, m)
	if err != nil {
		return fmt.Errorf("can't get old role: %w", err)
	}

	rules := role.Rules
	if rules == nil {
		return nil
	}

	for _, ruleSrc := range rules.PathRules {
		rule := make(map[string]any)
		rule["path"] = *ruleSrc.Path
		rule["rule_type"] = *ruleSrc.Type
		rule["capability"] = ruleSrc.Capabilities
		restrictedRules = append(restrictedRules, rule)
	}

	return setRestrictedRules(d, restrictedRules)
}

func resourceRoleRead(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	name := d.Id()

	role, err := getRole(d, name, m)
	if err != nil {
		return common.DiagnosticsFromErr(err)
	}

	if role.RoleAuthMethodsAssoc != nil {
		// only sync from the API when the user declared assocs; otherwise server-side
		// associations the user never authored would be written to state and cause a perpetual diff
		assocsSet := d.Get("assoc_auth_method").(*schema.Set)
		if len(assocsSet.List()) > 0 {
			err := readAuthMethodsAssoc(d, role.RoleAuthMethodsAssoc)
			if err != nil {
				return common.DiagnosticsFromErr(err)
			}
		}
	}

	if role.Rules != nil {
		if role.Rules.PathRules != nil {
			// only sync from the API when the user declared rules; otherwise server-side
			// default rules the user never authored would be written to state and cause a perpetual diff
			rulesSet := d.Get("rules").(*schema.Set)
			if len(rulesSet.List()) > 0 {
				err = readRules(d, role.Rules.PathRules)
			} else {
				err = readAdministrativeRules(d, role.Rules.PathRules)
			}
			if err != nil {
				return common.DiagnosticsFromErr(err)
			}
		}
	}

	deleteProtectionVal := "false"
	if role.DeleteProtection != nil {
		deleteProtectionVal = strconv.FormatBool(*role.DeleteProtection)
	}
	err = d.Set("delete_protection", deleteProtectionVal)
	if err != nil {
		return common.DiagnosticsFromErr(err)
	}

	if role.Comment != nil {
		err = d.Set("description", *role.Comment)
		if err != nil {
			return common.DiagnosticsFromErr(err)
		}
	}

	if role.Rules != nil && role.Rules.PathRules != nil {
		var eventForwarderNames []string
		for _, rule := range role.Rules.PathRules {
			if rule.Type == nil || rule.Path == nil {
				continue
			}

			// handle special access rules
			switch *rule.Type {
			case "reverse-rbac-rule":
				// reverse-rbac-rule has special slash prefix handling
				if err := d.Set("reverse_rbac_access", strings.TrimPrefix(*rule.Path, "/")); err != nil {
					return common.DiagnosticsFromErr(err)
				}
			case "event-forwarder-rule":
				// event-forwarder-rule has special handling for multiple event forwarder names
				eventForwarderNames = append(eventForwarderNames, *rule.Path)
			}
		}
		if len(eventForwarderNames) > 0 {
			if err := d.Set("event_forwarders_name", eventForwarderNames); err != nil {
				return common.DiagnosticsFromErr(err)
			}
		}
	}

	return nil
}

func resourceRoleUpdate(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {

	cleanEmptyAssocs(d)

	ok := true

	name := d.Get("name").(string)

	role, err := getRole(d, name, m)
	if err != nil {
		return common.DiagnosticsFromErr(err)
	}

	assocsSet := d.Get("assoc_auth_method").(*schema.Set)
	assocAuthMethodNewValues := assocsSet.List()
	if len(assocAuthMethodNewValues) > 0 {
		assocAuthMethodOldValues := extractAssocValues(role.RoleAuthMethodsAssoc)

		assocsToAdd, assosToUpdateNew := extractAssocsToCreateAndUpdate(assocAuthMethodNewValues, assocAuthMethodOldValues)
		assocsToDelete, assocToRewrite := extractAssocsToCreateAndUpdate(assocAuthMethodOldValues, assocAuthMethodNewValues)

		err, ok = assocRoleAuthMethod(ctx, name, assocsToDelete, assocsToAdd, assosToUpdateNew, m)
		if !ok {
			return common.DiagnosticsFromErr(err)
		}
		defer func() {
			if !ok {
				err, _ = assocRoleAuthMethod(ctx, name, assocsToAdd, assocsToDelete, assocToRewrite, m)
				if err != nil {
					err = fmt.Errorf("fatal error, can't delete new role association after bad update: %v", err)
				}
			}
		}()
	}

	rules := role.Rules
	if rules == nil {
		return nil
	}

	rulesSet := d.Get("rules").(*schema.Set)
	roleRulesNewValues := rulesSet.List()

	roleRulesOldValues := extractRoleRuleOldValues(rules.PathRules)

	rulesToAdd := extractRulesToSet(d, roleRulesNewValues, roleRulesOldValues)
	rulesToDelete := extractRulesToSet(d, roleRulesOldValues, roleRulesNewValues)

	// TODO remove after debugging- ASM-13468
	if v, _ := strconv.ParseBool(os.Getenv("DEBUG_ROLE_RULES")); v {
		newRulesFormatted := derefRulesMap(roleRulesNewValues)

		tflog.Debug(ctx, fmt.Sprintf("existing_role_rules: %v", roleRulesOldValues))
		tflog.Debug(ctx, fmt.Sprintf("requested_role_rules: %v", newRulesFormatted))
		tflog.Debug(ctx, fmt.Sprintf("rules_to_delete: %v", rulesToDelete))
		tflog.Debug(ctx, fmt.Sprintf("rules_to_add: %v", rulesToAdd))
	}

	err, ok = setRoleRules(ctx, name, rulesToDelete, rulesToAdd, m)
	defer func() {
		if !ok {
			err, _ := setRoleRules(ctx, name, rulesToAdd, rulesToDelete, m)
			if err != nil {
				tflog.Error(ctx, fmt.Sprintf("failed to rollback role rules after error: %v", err))
			}
		}
	}()
	if !ok {
		return common.DiagnosticsFromErr(err)
	}

	accessRulesNewValues := getNewAccessRules(d)
	accessRulesOldValues := saveRoleAccessRuleOldValues(rules.PathRules)
	description := d.Get("description").(string)
	deleteProtection := d.Get("delete_protection").(string)
	reverseRbacAccess := d.Get("reverse_rbac_access").(string)

	err, ok = updateRoleAccessRules(ctx, d, name, description, deleteProtection, reverseRbacAccess, accessRulesNewValues, m)
	if !ok {
		errInner, okInner := updateRoleAccessRules(ctx, d, name, description, deleteProtection, reverseRbacAccess, accessRulesOldValues, m)
		if !okInner {
			err = fmt.Errorf("fatal error, can't restore role access rules after bad update: %v", errInner)
		}

		return common.DiagnosticsFromErr(fmt.Errorf("can't update role access rule: %w", err))
	}

	d.SetId(name)

	return nil
}

func derefRulesMap(m []any) []map[string]any {
	rules := make([]map[string]any, 0, len(m))
	for _, v := range m {
		rule := v.(map[string]any)
		rule["capability"] = getCapability(rule["capability"])
		rules = append(rules, rule)
	}
	return rules

}

func resourceRoleDelete(ctx context.Context, d *schema.ResourceData, m interface{}) diag.Diagnostics {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	name := d.Id()

	deleteRole := akeyless_api.DeleteRole{
		Name:  name,
		Token: &token,
	}

	_, res, err := client.DeleteRole(ctx).Body(deleteRole).Execute()
	if err != nil {
		return common.DiagnosticsFromErr(common.HandleError("can't delete role", res, err))
	}

	return nil
}

func resourceRoleImport(d *schema.ResourceData, m interface{}) ([]*schema.ResourceData, error) {

	name := d.Id()

	role, err := getRole(d, name, m)
	if err != nil {
		return nil, err
	}

	rules := role.Rules
	if rules == nil {
		// ok - role with no rules
		return nil, nil
	}

	if rules.PathRules == nil {
		return nil, nil
	}

	err = readRules(d, rules.PathRules)
	if err != nil {
		return nil, err
	}

	err = d.Set("name", name)
	if err != nil {
		return nil, err
	}

	return []*schema.ResourceData{d}, nil
}

func getRole(d *schema.ResourceData, name string, m interface{}) (*akeyless_api.Role, error) {
	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	ctx := context.Background()

	body := akeyless_api.GetRole{
		Name:  name,
		Token: &token,
	}
	role, res, err := client.GetRole(ctx).Body(body).Execute()
	if err != nil {
		return &akeyless_api.Role{}, common.HandleReadError(d, "can't get role", res, err)
	}
	return role, nil
}

func readAuthMethodsAssoc(d *schema.ResourceData, authMethodsAssoc []akeyless_api.RoleAuthMethodAssociation) error {

	roleAuthMethodsAssoc := extractAssocValues(authMethodsAssoc)

	err := d.Set("assoc_auth_method", roleAuthMethodsAssoc)
	if err != nil {
		return err
	}
	return nil
}

func readAdministrativeRules(d *schema.ResourceData, rules []akeyless_api.PathRule) error {
	for _, ruleSrc := range rules {
		if ruleSrc.Type == nil || ruleSrc.Path == nil || !isAccessRule(*ruleSrc.Type) {
			continue
		}
		err := setAccessRuleField(d, *ruleSrc.Type, *ruleSrc.Path)
		if err != nil {
			return err
		}
	}
	return nil
}

func readRules(d *schema.ResourceData, rules []akeyless_api.PathRule) error {
	if err := readAdministrativeRules(d, rules); err != nil {
		return err
	}

	return readObjectRules(d, rules)
}

func readObjectRules(d *schema.ResourceData, rules []akeyless_api.PathRule) error {
	var roleRules []interface{}

	for _, ruleSrc := range rules {
		if !isAccessRule(*ruleSrc.Type) {
			isRestrictedRule := false
			restrictedRules := extractRestrictedRules(d)
			for _, restrictedRule := range restrictedRules {
				if *ruleSrc.Type == restrictedRule["rule_type"] &&
					*ruleSrc.Path == restrictedRule["path"] {
					isRestrictedRule = true
					break
				}
			}
			if !isRestrictedRule {
				rolesDst := make(map[string]interface{})

				capabilities := ruleSrc.Capabilities
				switch *ruleSrc.Type {
				case "sra-rule":
					capabilities = convertSraCapabilities(capabilities)
				case "ara-rule":
					capabilities = convertAraCapabilities(capabilities)
				}

				rolesDst["capability"] = capabilities
				rolesDst["path"] = *ruleSrc.Path
				rolesDst["rule_type"] = *ruleSrc.Type
				roleRules = append(roleRules, rolesDst)
			}
		}
	}

	return d.Set("rules", roleRules)
}

func convertSraCapabilities(capabilities []string) []string {
	newCapabilities := make([]string, len(capabilities))
	for i, capability := range capabilities {
		switch capability {
		case "sra_transparently_connect":
			newCapabilities[i] = "allow_access"
		case "sra_request_for_access":
			newCapabilities[i] = "request_access"
		case "sra_require_justification":
			newCapabilities[i] = "justify_access_only"
		case "sra_approval_authority":
			newCapabilities[i] = "approval_authority"
		case "sra_upload_files":
			newCapabilities[i] = "upload_files"
		case "sra_download_files":
			newCapabilities[i] = "download_files"
		}
	}
	return newCapabilities
}

// convertAraCapabilities maps the stored ara-rule capabilities to the names
// used in the configuration. Unknown capabilities are kept as they are.
func convertAraCapabilities(capabilities []string) []string {
	newCapabilities := make([]string, len(capabilities))
	for i, capability := range capabilities {
		switch capability {
		case "ara_allow_access":
			newCapabilities[i] = "allow_access"
		default:
			newCapabilities[i] = capability
		}
	}
	return newCapabilities
}

func extractAssocsToCreateAndUpdate(newAssocs, oldAssocs []interface{}) ([]interface{}, []interface{}) {
	var toAdd, toUpdate []interface{}

	for _, newAssocInterface := range newAssocs {
		assocExists := false
		newAssoc := newAssocInterface.(map[string]interface{})
		newSubClaims := newAssoc["sub_claims"].(map[string]interface{})

		for _, oldAssocInterface := range oldAssocs {
			oldAssoc := oldAssocInterface.(map[string]interface{})
			oldSubClaims := oldAssoc["sub_claims"].(map[string]interface{})

			if newAssoc["am_name"].(string) == oldAssoc["am_name"].(string) {
				assocExists = true
				if !reflect.DeepEqual(newSubClaims, oldSubClaims) {
					assocNewMap := make(map[string]interface{})
					if oldAssoc["assoc_id"] != nil {
						assocNewMap["assoc_id"] = oldAssoc["assoc_id"]
					} else {
						assocNewMap["assoc_id"] = newAssoc["assoc_id"] // for delete on error case
					}
					assocNewMap["am_name"] = newAssoc["am_name"]
					assocNewMap["sub_claims"] = newAssoc["sub_claims"].(map[string]interface{})
					if newAssoc["case_sensitive"] != nil {
						assocNewMap["case_sensitive"] = newAssoc["case_sensitive"]
					} else {
						assocNewMap["case_sensitive"] = ""
					}
					toUpdate = append(toUpdate, assocNewMap)
				}
				break
			}
		}
		if !assocExists {
			toAdd = append(toAdd, newAssoc)
		}
	}

	return toAdd, toUpdate
}

func extractRulesToSet(d *schema.ResourceData, newRules, oldRules []any) []any {
	var toSet []any

	for _, newRuleI := range newRules {
		newRule := newRuleI.(map[string]any)

		if isAccessRule(newRule["rule_type"].(string)) {
			continue // set only regular rules
		}
		if isRestrictedRule(d, newRule) {
			continue // restricted rules can't be removed
		}
		if isRuleExistsInOldRules(newRule, oldRules) {
			continue // rule already exists - redundant to add it
		}

		toSet = append(toSet, newRule)
	}

	return toSet
}

// check if a given rule is restricted (can't be removed/updated)
func isRestrictedRule(d *schema.ResourceData, rule map[string]any) bool {
	restrictedRules := extractRestrictedRules(d)
	for _, restrictedRule := range restrictedRules {
		if rule["rule_type"] == restrictedRule["rule_type"] &&
			rule["path"] == restrictedRule["path"] {
			return true
		}
	}
	return false
}

// check if a given rule is equal to another rule (same path, type, and capabilities)
func isRuleExistsInOldRules(newRule map[string]any, oldRules []interface{}) bool {
	for _, oldRuleI := range oldRules {
		oldRule := oldRuleI.(map[string]any)
		if areRulesEqual(newRule, oldRule) {
			return true
		}
	}
	return false
}

func assocRoleAuthMethod(ctx context.Context, name string, assocAuthMethodToDelete, assocAuthMethodToAdd, assocAuthMethodToUpdate []interface{}, m interface{}) (error, bool) {
	var err error
	var ok bool

	err, ok = deleteRoleAssocs(ctx, assocAuthMethodToDelete, m)
	if !ok {
		return err, ok
	}

	err, ok = addRoleAssocs(ctx, name, assocAuthMethodToAdd, m)
	if !ok {
		return err, ok
	}

	err, ok = updateRoleAssocs(ctx, assocAuthMethodToUpdate, m)
	if !ok {
		return err, ok
	}

	return nil, true
}

func deleteRoleAssocs(ctx context.Context, assocs []interface{}, m interface{}) (error, bool) {

	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	for _, v := range assocs {
		association := akeyless_api.DeleteRoleAssociation{
			AssocId: v.(map[string]interface{})["assoc_id"].(string),
			Token:   &token,
		}
		_, resp, err := client.DeleteRoleAssociation(ctx).Body(association).Execute()
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusNotFound {
				continue
			}
			return common.HandleError("can't delete role association", resp, err), false
		}
	}

	return nil, true
}

func addRoleAssocs(ctx context.Context, name string, assocAuthMethod []interface{}, m interface{}) (error, bool) {

	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	for _, v := range assocAuthMethod {
		assoc := v.(map[string]interface{})
		authMethodName := assoc["am_name"].(string)
		subClaims := assoc["sub_claims"].(map[string]interface{})
		caseSensitive := assoc["case_sensitive"].(string)
		sc := make(map[string]string, len(subClaims))
		for k, v := range subClaims {
			sc[k] = v.(string)
		}

		asBody := akeyless_api.AssocRoleAuthMethod{
			RoleName:      name,
			AmName:        authMethodName,
			SubClaims:     &sc,
			CaseSensitive: &caseSensitive,
			Token:         &token,
		}

		_, resp, err := client.AssocRoleAuthMethod(ctx).Body(asBody).Execute()
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusConflict {
				continue
			}
			return common.HandleError("can't create role association", resp, err), false
		}
	}
	return nil, true
}

func updateRoleAssocs(ctx context.Context, assocAuthMethods []interface{}, m interface{}) (error, bool) {

	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	for _, v := range assocAuthMethods {
		assoc := v.(map[string]interface{})
		assocId := assoc["assoc_id"].(string)
		subClaims := assoc["sub_claims"].(map[string]interface{})
		caseSensitive := assoc["case_sensitive"].(string)
		sc := make(map[string]string, len(subClaims))
		for k, v := range subClaims {
			sc[k] = v.(string)
		}

		asBody := akeyless_api.UpdateAssoc{
			AssocId:       assocId,
			SubClaims:     &sc,
			Token:         &token,
			CaseSensitive: &caseSensitive,
		}

		_, resp, err := client.UpdateAssoc(ctx).Body(asBody).Execute()
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusConflict {
				continue
			}
			return common.HandleError("can't update association", resp, err), false
		}
	}
	return nil, true
}

func setRoleRules(ctx context.Context, name string, rulesToDelete, rulesToAdd []interface{}, m interface{}) (error, bool) {
	var err error
	var ok bool

	err, ok = deleteRoleRules(ctx, name, rulesToDelete, m)
	if !ok {
		return err, ok
	}

	err, ok = addRoleRules(ctx, name, rulesToAdd, m)
	if !ok {
		return err, ok
	}

	return nil, true
}

func deleteRoleRules(ctx context.Context, name string, rules []interface{}, m interface{}) (err error, ok bool) {

	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	for _, v := range rules {
		ruleMap := v.(map[string]interface{})
		rule := akeyless_api.DeleteRoleRule{
			RoleName: name,
			Path:     ruleMap["path"].(string),
			RuleType: akeyless_api.PtrString(ruleMap["rule_type"].(string)),
			Token:    &token,
		}
		_, resp, err := client.DeleteRoleRule(ctx).Body(rule).Execute()
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusNotFound {
				continue
			}
			return common.HandleError("can't delete role rule", resp, err), false
		}
	}

	return nil, true
}

func addRoleRules(ctx context.Context, name string, roleRules []interface{}, m interface{}) (error, bool) {
	var warn error

	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	for _, v := range roleRules {
		roles := v.(map[string]interface{})
		capability := getCapability(roles["capability"])
		path := roles["path"].(string)
		ruleType := roles["rule_type"].(string)
		if ruleType == "search-rule" || ruleType == "reports-rule" {
			warnMsgToAppend := "Deprecated: rule types 'search-rule and reports-rule' are deprecated and will be removed, please use 'audit_access' or 'analytics_access' instead"
			warn = fmt.Errorf("%v. %v", warn, warnMsgToAppend)
		} else if !isValidRuleType(ruleType) {
			return fmt.Errorf("wrong rule types"), false
		}

		setRoleRule := akeyless_api.SetRoleRule{
			RoleName:   name,
			Capability: capability,
			Path:       path,
			RuleType:   akeyless_api.PtrString(ruleType),
			Token:      &token,
		}

		_, resp, err := client.SetRoleRule(ctx).Body(setRoleRule).Execute()
		if err != nil {
			return common.HandleError("can't set role rules", resp, err), false
		}
	}

	return warn, true
}

func getNewAccessRules(d *schema.ResourceData) []interface{} {
	var accessRules []interface{}

	auditAccess := d.Get("audit_access").(string)
	if auditAccess != "" {
		path := convertPathNameOpposite(auditAccess)
		auditAccessMap := map[string]interface{}{"capability": "read", "path": path, "rule_type": "search-rule"}
		accessRules = append(accessRules, auditAccessMap)
	}

	analyticsAccess := d.Get("analytics_access").(string)
	if analyticsAccess != "" {
		path := convertPathNameOpposite(analyticsAccess)
		analyticsAccessMap := map[string]interface{}{"capability": "read", "path": path, "rule_type": "reports-rule"}
		accessRules = append(accessRules, analyticsAccessMap)
	}

	gwAnalyticsAccess := d.Get("gw_analytics_access").(string)
	if gwAnalyticsAccess != "" {
		path := convertPathNameOpposite(gwAnalyticsAccess)
		gwAnalyticsAccessMap := map[string]interface{}{"capability": "read", "path": path, "rule_type": "gw-reports-rule"}
		accessRules = append(accessRules, gwAnalyticsAccessMap)
	}

	sraReportsAccess := d.Get("sra_reports_access").(string)
	if sraReportsAccess != "" {
		path := convertPathNameOpposite(sraReportsAccess)
		sraReportsAccessMap := map[string]interface{}{"capability": "read", "path": path, "rule_type": "sra-reports-rule"}
		accessRules = append(accessRules, sraReportsAccessMap)
	}

	araReportsAccess := d.Get("ara_reports_access").(string)
	if araReportsAccess != "" {
		path := convertPathNameOpposite(araReportsAccess)
		araReportsAccessMap := map[string]interface{}{"capability": "read", "path": path, "rule_type": "ara-reports-rule"}
		accessRules = append(accessRules, araReportsAccessMap)
	}

	usageReportsAccess := d.Get("usage_reports_access").(string)
	if usageReportsAccess != "" {
		path := convertPathNameOpposite(usageReportsAccess)
		usageReportsAccessMap := map[string]interface{}{"capability": "read", "path": path, "rule_type": "usage-reports-rule"}
		accessRules = append(accessRules, usageReportsAccessMap)
	}

	eventCenterAccess := d.Get("event_center_access").(string)
	if eventCenterAccess != "" {
		path := convertPathNameOpposite(eventCenterAccess)
		eventCenterAccessMap := map[string]interface{}{"capability": "read", "path": path, "rule_type": "event-rule"}
		accessRules = append(accessRules, eventCenterAccessMap)
	}

	eventForwardersAccess := d.Get("event_forwarders_access").(string)
	if eventForwardersAccess != "" {
		path := convertPathNameOpposite(eventForwardersAccess)
		eventForwardersAccessMap := map[string]interface{}{"capability": "read", "path": path, "rule_type": "event-forwarder-rule"}
		accessRules = append(accessRules, eventForwardersAccessMap)
	}

	isiAccess := d.Get("isi_access").(string)
	if isiAccess != "" {
		path := convertPathNameOpposite(isiAccess)
		isiAccessMap := map[string]interface{}{"capability": "read", "path": path, "rule_type": "isi-rule"}
		accessRules = append(accessRules, isiAccessMap)
	}

	unlockSecrets := d.Get("unlock_secrets").(string)
	if unlockSecrets != "" {
		path := convertPathNameOpposite(unlockSecrets)
		unlockSecretsMap := map[string]interface{}{"capability": "read", "path": path, "rule_type": "unlock-secrets-rule"}
		accessRules = append(accessRules, unlockSecretsMap)
	}

	approveAccessRequest := d.Get("approve_access_request").(string)
	if approveAccessRequest != "" {
		path := convertPathNameOpposite(approveAccessRequest)
		approveAccessRequestMap := map[string]interface{}{"capability": "read", "path": path, "rule_type": "approve-access-request-rule"}
		accessRules = append(accessRules, approveAccessRequestMap)
	}

	return accessRules
}

func updateRoleAccessRules(ctx context.Context, d *schema.ResourceData, name, description, deleteProtection, reverseRbacAccess string,
	accessRules []interface{}, m interface{}) (error, bool) {

	provider := m.(*providerMeta)
	client := *provider.client
	token := *provider.token

	var (
		auditAccess           = "none"
		analyticsAccess       = "none"
		gwAnalyticsAccess     = "none"
		sraReportsAccess      = "none"
		araReportsAccess      = "none"
		usageReportsAccess    = "none"
		eventCenterAccess     = "none"
		eventForwardersAccess = "none"
		isiAccess             = "none"
		unlockSecrets         = "none"
		approveAccessRequest  = "none"
	)

	for _, rule := range accessRules {
		ruleType := rule.(map[string]any)["rule_type"].(string)
		rulePath := convertPathNameWithNoneOption(rule.(map[string]any)["path"].(string))

		switch ruleType {
		case "search-rule":
			auditAccess = rulePath
		case "reports-rule":
			analyticsAccess = rulePath
		case "gw-reports-rule":
			gwAnalyticsAccess = rulePath
		case "sra-reports-rule":
			sraReportsAccess = rulePath
		case "ara-reports-rule":
			araReportsAccess = rulePath
		case "usage-reports-rule":
			usageReportsAccess = rulePath
		case "event-rule":
			eventCenterAccess = rulePath
		case "event-forwarder-rule":
			eventForwardersAccess = rulePath
		case "isi-rule":
			isiAccess = rulePath
		case "unlock-secrets-rule":
			unlockSecrets = rulePath
		case "approve-access-request-rule":
			approveAccessRequest = rulePath
		}
	}

	updateBody := akeyless_api.UpdateRole{
		Name:                 name,
		Token:                &token,
		AuditAccess:          akeyless_api.PtrString(auditAccess),
		AnalyticsAccess:      akeyless_api.PtrString(analyticsAccess),
		GwAnalyticsAccess:    akeyless_api.PtrString(gwAnalyticsAccess),
		SraReportsAccess:     akeyless_api.PtrString(sraReportsAccess),
		AraReportsAccess:     akeyless_api.PtrString(araReportsAccess),
		UsageReportsAccess:   akeyless_api.PtrString(usageReportsAccess),
		EventCenterAccess:    akeyless_api.PtrString(eventCenterAccess),
		EventForwarderAccess: akeyless_api.PtrString(eventForwardersAccess),
		IsiAccess:            akeyless_api.PtrString(isiAccess),
		UnlockSecrets:        akeyless_api.PtrString(unlockSecrets),
		ApproveAccessRequest: akeyless_api.PtrString(approveAccessRequest),
	}
	common.GetAkeylessPtr(&updateBody.Description, description)
	common.GetAkeylessPtr(&updateBody.DeleteProtection, deleteProtection)
	common.GetAkeylessPtr(&updateBody.ReverseRbacAccess, reverseRbacAccess)

	_, resp, err := client.UpdateRole(ctx).Body(updateBody).Execute()
	if err != nil {
		return common.HandleError("can't update role", resp, err), false
	}

	return nil, true
}

func extractAssocValues(assocs []akeyless_api.RoleAuthMethodAssociation) []interface{} {
	var assocValues []interface{}

	for _, assoc := range assocs {
		assocMap := make(map[string]interface{})
		assocMap["assoc_id"] = *assoc.AssocId
		assocMap["am_name"] = *assoc.AuthMethodName
		assocMap["access_id"] = *assoc.AuthMethodAccessId
		assocMap["case_sensitive"] = strconv.FormatBool(*assoc.SubClaimsCaseSensitive)

		sc := *assoc.AuthMethodSubClaims
		subClaims := make(map[string]interface{})
		for key, value := range sc {
			subClaims[key] = strings.Join(value, ",")
		}
		assocMap["sub_claims"] = subClaims

		assocValues = append(assocValues, assocMap)
	}

	return assocValues
}

// assocs are of type set, therefore it includes removed assocs
// that should not be part of the plan and we must cleanup them.
func cleanEmptyAssocs(d *schema.ResourceData) error {
	assocsSet := d.Get("assoc_auth_method").(*schema.Set)
	assocs := assocsSet.List()

	var assocsTotal []interface{}

	for _, assocInterface := range assocs {
		assoc := assocInterface.(map[string]interface{})
		if assoc["am_name"] != "" {
			assocsTotal = append(assocsTotal, assoc)
		}
	}

	err := d.Set("assoc_auth_method", assocsTotal)
	if err != nil {
		return err
	}
	return nil
}

func extractRoleRuleOldValues(roleRules []akeyless_api.PathRule) []interface{} {
	var roleRulesOldValues []interface{}

	for _, val := range roleRules {
		rulesMap := make(map[string]interface{})

		// Compare in the config's form, or an unchanged ara-rule is deleted
		// and set again on every update.
		capabilities := val.Capabilities
		if *val.Type == "ara-rule" {
			capabilities = convertAraCapabilities(capabilities)
		}

		rulesMap["capability"] = capabilities
		rulesMap["path"] = *val.Path
		rulesMap["rule_type"] = *val.Type

		roleRulesOldValues = append(roleRulesOldValues, rulesMap)
	}

	return roleRulesOldValues
}

func saveRoleAccessRuleOldValues(roleRules []akeyless_api.PathRule) []interface{} {

	var roleRulesOldValues = generateEmptyAccessRulesSet()

	for _, rule := range roleRules {
		rType := *rule.Type
		if isAccessRule(rType) {
			for i, val := range roleRulesOldValues {
				if val.(map[string]interface{})["rule_type"] == rType {
					roleRulesOldValues[i].(map[string]interface{})["capability"] = rule.Capabilities
					roleRulesOldValues[i].(map[string]interface{})["path"] = *rule.Path
				}
			}
		}
	}

	return roleRulesOldValues
}

func generateEmptyAccessRulesSet() []any {
	accessCap := []string{"read"}
	accessCapAll := []string{"read", "list", "create", "update", "delete"}

	searchRule := map[string]any{"capability": accessCap, "path": "", "rule_type": "search-rule"}
	reportsRule := map[string]any{"capability": accessCap, "path": "", "rule_type": "reports-rule"}
	gwReportsRule := map[string]any{"capability": accessCap, "path": "", "rule_type": "gw-reports-rule"}
	sraReportsRule := map[string]any{"capability": accessCap, "path": "", "rule_type": "sra-reports-rule"}
	araReportsRule := map[string]any{"capability": accessCap, "path": "", "rule_type": "ara-reports-rule"}
	UsageReportRule := map[string]any{"capability": accessCap, "path": "", "rule_type": "usage-reports-rule"}
	eventRule := map[string]any{"capability": accessCap, "path": "", "rule_type": "event-rule"}
	eventForwarderRule := map[string]any{"capability": accessCapAll, "path": "", "rule_type": "event-forwarder-rule"}
	isiRule := map[string]any{"capability": accessCap, "path": "", "rule_type": "isi-rule"}
	unlockSecretsRule := map[string]any{"capability": accessCap, "path": "", "rule_type": "unlock-secrets-rule"}
	approveAccessRequestRule := map[string]any{"capability": accessCap, "path": "", "rule_type": "approve-access-request-rule"}

	return []any{searchRule, reportsRule, gwReportsRule, sraReportsRule, araReportsRule, UsageReportRule, eventRule, eventForwarderRule, isiRule, unlockSecretsRule, approveAccessRequestRule}
}

func isAccessRule(ruleType string) bool {
	return ruleType == "search-rule" ||
		ruleType == "reports-rule" ||
		ruleType == "gw-reports-rule" ||
		ruleType == "sra-reports-rule" ||
		ruleType == "ara-reports-rule" ||
		ruleType == "usage-reports-rule" ||
		ruleType == "event-rule" ||
		ruleType == "event-forwarder-rule" ||
		ruleType == "isi-rule" ||
		ruleType == "unlock-secrets-rule" ||
		ruleType == "approve-access-request-rule"
}

func setAccessRuleField(d *schema.ResourceData, roleType, rolePath string) error {

	rolePath = convertPathName(rolePath)
	switch roleType {
	case "search-rule":
		return d.Set("audit_access", rolePath)
	case "reports-rule":
		return d.Set("analytics_access", rolePath)
	case "gw-reports-rule":
		return d.Set("gw_analytics_access", rolePath)
	case "sra-reports-rule":
		return d.Set("sra_reports_access", rolePath)
	case "ara-reports-rule":
		return d.Set("ara_reports_access", rolePath)
	case "usage-reports-rule":
		return d.Set("usage_reports_access", rolePath)
	case "event-rule":
		return d.Set("event_center_access", rolePath)
	case "event-forwarder-rule":
		return d.Set("event_forwarders_access", rolePath)
	case "isi-rule":
		return d.Set("isi_access", rolePath)
	case "unlock-secrets-rule":
		return d.Set("unlock_secrets", rolePath)
	case "approve-access-request-rule":
		return d.Set("approve_access_request", rolePath)
	default:
		return nil
	}
}

func convertPathName(rolePath string) string {
	switch rolePath {
	case "/*":
		return "all"
	case "/self":
		return "own"
	case "/scoped":
		return "scoped"
	default:
		return ""
	}
}

func convertPathNameWithNoneOption(rolePath string) string {
	switch rolePath {
	case "/*":
		return "all"
	case "/self":
		return "own"
	case "/scoped":
		return "scoped"
	default:
		return "none"
	}
}

func convertPathNameOpposite(rolePath string) string {
	switch rolePath {
	case "all":
		return "/*"
	case "own":
		return "/self"
	case "scoped":
		return "/scoped"
	default:
		return ""
	}
}

func getCapability(capability interface{}) []string {
	if capSlice, ok := capability.([]string); ok {
		return capSlice
	} else if capSet, ok := capability.(*schema.Set); ok {
		return common.ExpandStringList(capSet.List())
	}
	return nil
}

func areRulesEqual(rule1, rule2 map[string]any) bool {
	rule1Cap := getCapability(rule1["capability"])
	rule1Path := rule1["path"].(string)
	rule1Type := rule1["rule_type"].(string)

	rule2Cap := getCapability(rule2["capability"])
	rule2Path := rule2["path"].(string)
	rule2Type := rule2["rule_type"].(string)

	return areCapabilitiesEqual(rule1Cap, rule2Cap) && rule1Path == rule2Path && rule1Type == rule2Type
}

func areCapabilitiesEqual(c1, c2 []string) bool {
	sort.Strings(c1)
	sort.Strings(c2)
	return reflect.DeepEqual(c1, c2)
}

func isValidRuleType(ruleType string) bool {
	validRuleTypes := map[string]struct{}{
		"item-rule": {}, "role-rule": {}, "target-rule": {}, "auth-method-rule": {}, "sra-rule": {}, "ara-rule": {},
	}
	if _, valid := validRuleTypes[ruleType]; valid {
		return true
	}
	return false
}
