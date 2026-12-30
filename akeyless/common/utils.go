package common

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func DiffSuppressDuration(_, old, new string, _ *schema.ResourceData) bool {
	// Parse both durations and compare them
	oldDuration, oldErr := time.ParseDuration(old)
	newDuration, newErr := time.ParseDuration(new)

	// If both parse successfully, compare the durations
	if oldErr == nil && newErr == nil {
		return oldDuration == newDuration
	}

	// If parsing fails, fall back to string comparison
	return old == new
}

func DiffSuppressOnLeadingSlash(_, old, new string, _ *schema.ResourceData) bool {
	return EnsureLeadingSlash(old) == EnsureLeadingSlash(new)
}

func DiffSuppressOnSlashes(_, old, new string, _ *schema.ResourceData) bool {
	return strings.Trim(old, "/") == strings.Trim(new, "/")
}

var allLetters = []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
var lowerLetters = []rune("abcdefghijklmnopqrstuvwxyz")

func GenerateRandomAlphaNumericString(length int) string {
	s := make([]rune, length)

	for i := range s {
		s[i] = allLetters[rand.Intn(len(allLetters))]
	}

	return string(s)
}

func GenerateRandomLowercasedString(length int) string {
	s := make([]rune, length)

	for i := range s {
		s[i] = lowerLetters[rand.Intn(len(lowerLetters))]
	}

	return string(s)
}

func ExpandStringList(configured []interface{}) []string {
	vs := make([]string, 0, len(configured))
	for _, v := range configured {
		val, ok := v.(string)
		if ok && val != "" {
			vs = append(vs, val)
		}
	}
	return vs
}

func ExpandStringMap(raw map[string]interface{}) map[string]string {
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		out[k] = v.(string)
	}
	return out
}

func ErrorDiagnostics(message string) diag.Diagnostic {
	return diag.Diagnostic{
		Severity: diag.Error,
		Summary:  message,
	}
}

func WarningDiagnostics(message string) diag.Diagnostic {
	return diag.Diagnostic{
		Severity: diag.Warning,
		Summary:  message,
	}
}

func GetAkeylessPtr(ptr any, val any) {

	switch ptr.(type) {
	case *string:
		if v, ok := val.(string); ok {
			a := ptr.(*string)
			*a = v
			return
		}
	case **string:
		if v, ok := val.(string); ok {
			a := ptr.(**string)
			*a = akeyless_api.PtrString(v)
			return
		}
	case *[]string:
		a := ptr.(*[]string)
		if v, ok := val.(string); ok {
			*a = []string{v}
			return
		}
		if v, ok := val.([]string); ok {
			*a = v
			return
		}
	case **[]string:
		a := ptr.(**[]string)
		if v, ok := val.(string); ok {
			*a = &[]string{v}
			return
		}
		if v, ok := val.([]string); ok {
			*a = &v
			return
		}
	case **bool:
		if v, ok := val.(bool); ok {
			a := ptr.(**bool)
			*a = akeyless_api.PtrBool(v)
			return
		}
	case *bool:
		if v, ok := val.(bool); ok {
			a := ptr.(*bool)
			*a = v
			return
		}
	case *akeyless_api.NullableBool:
		// SDK v5.0.47 turned some *bool request fields into NullableBool; set them like **bool.
		if v, ok := val.(bool); ok {
			ptr.(*akeyless_api.NullableBool).Set(akeyless_api.PtrBool(v))
			return
		}
	case **int64:
		if v, ok := val.(int); ok {
			a := ptr.(**int64)
			*a = akeyless_api.PtrInt64(int64(v))
			return
		}
	case **int32:
		if v, ok := val.(int); ok {
			a := ptr.(**int32)
			*a = akeyless_api.PtrInt32(int32(v))
			return
		}
	case **int:
		if v, ok := val.(int); ok {
			a := ptr.(**int)
			*a = akeyless_api.PtrInt(v)
			return
		}
	case *int64:
		if v, ok := val.(int); ok {
			a := ptr.(*int64)
			*a = int64(v)
			return
		}
	case *int32:
		if v, ok := val.(int); ok {
			a := ptr.(*int32)
			*a = int32(v)
			return
		}
	case *int:
		if v, ok := val.(int); ok {
			a := ptr.(*int)
			*a = v
			return
		}
	case **float32:
		if v, ok := val.(float32); ok {
			a := ptr.(**float32)
			*a = akeyless_api.PtrFloat32(v)
			return
		}
	case **float64:
		if v, ok := val.(float64); ok {
			a := ptr.(**float64)
			*a = akeyless_api.PtrFloat64(v)
			return
		}
	case **time.Time:
		if v, ok := val.(time.Time); ok {
			a := ptr.(**time.Time)
			*a = akeyless_api.PtrTime(v)
			return
		}
	case *float32:
		if v, ok := val.(float32); ok {
			a := ptr.(*float32)
			*a = v
			return
		}
	case *float64:
		if v, ok := val.(float64); ok {
			a := ptr.(*float64)
			*a = v
			return
		}
	case *time.Time:
		if v, ok := val.(time.Time); ok {
			a := ptr.(*time.Time)
			*a = v
			return
		}
	case **map[string]string:
		if v, ok := val.(map[string]interface{}); ok {
			mapString := make(map[string]string)
			for key, value := range v {
				strKey := fmt.Sprintf("%v", key)
				strValue := fmt.Sprintf("%v", value)
				mapString[strKey] = strValue
			}
			a := ptr.(**map[string]string)
			*a = &mapString
			return
		}
	default:
		panic("invalid type")
		//*ptr = val
	}
}

func GetTargetName(itemTargetsAssoc []akeyless_api.ItemTargetAssociation) string {

	targets := withoutKeyProvisioning(itemTargetsAssoc)
	if len(targets) == 0 {
		return ""
	}

	if len(targets) == 1 {
		if targets[0].TargetName == nil {
			return ""
		}
		return *targets[0].TargetName
	}
	names := make([]string, 0)
	for _, t := range targets {
		if t.TargetName != nil {
			names = append(names, *t.TargetName)
		}
	}
	return strings.Join(names, ",")
}

// SetTargetGeneralAttributes stores the version and lock settings of a target, which the API returns
// under the "general" attribute.
func SetTargetGeneralAttributes(d *schema.ResourceData, attributes map[string]interface{}) error {
	general, _ := attributes["general"].(map[string]interface{})
	for _, field := range []string{"max_versions", "lock_on_read", "lock_ttl", "rotate_on_unlock"} {
		if value, ok := general[field]; ok {
			if err := d.Set(field, fmt.Sprintf("%v", value)); err != nil {
				return err
			}
		}
	}
	return nil
}

func GetTargetType(itemTargetsAssoc []akeyless_api.ItemTargetAssociation) string {

	targets := withoutKeyProvisioning(itemTargetsAssoc)
	if len(targets) == 0 {
		return ""
	}
	return targets[0].GetTargetType()
}

// withoutKeyProvisioning drops the SSH key provisioning associations of a rotated secret.
// They are managed by akeyless_rotated_secret_provision, not by the item's target_name.
func withoutKeyProvisioning(assocs []akeyless_api.ItemTargetAssociation) []akeyless_api.ItemTargetAssociation {
	out := make([]akeyless_api.ItemTargetAssociation, 0, len(assocs))
	for _, a := range assocs {
		if a.GetAttributes()["ssh_key_provisioning"] != "true" {
			out = append(out, a)
		}
	}
	return out
}

func GetRotatorUscSync(associatedItems []akeyless_api.ItemUSCSyncAssociation, uscName, remoteSecretName string) (*akeyless_api.UscSyncInfo, bool) {
	normalizedUscName := strings.TrimPrefix(uscName, "/")
	for _, assoc := range associatedItems {
		if assoc.ItemName == nil || strings.TrimPrefix(*assoc.ItemName, "/") != normalizedUscName {
			continue
		}

		if assoc.Attributes == nil {
			return nil, false
		}
		attr := assoc.Attributes

		if attr.SecretName == nil || *attr.SecretName != remoteSecretName {
			return nil, false
		}

		return attr, true
	}
	return nil, false
}

func SetUscSyncInfo(d *schema.ResourceData, info *akeyless_api.UscSyncInfo) error {
	err := d.Set("namespace", info.GetNamespace())
	if err != nil {
		return err
	}
	err = d.Set("filter_secret_value", info.GetJqSecretFilter())
	if err != nil {
		return err
	}
	err = d.Set("environments", info.GetSelectedEnvironments())
	if err != nil {
		return err
	}
	err = d.Set("repositories", info.GetSelectedRepositories())
	if err != nil {
		return err
	}
	return d.Set("gcp_project_id", info.GetProject())
}

func GetTagsForUpdate(d *schema.ResourceData, name, token string, newTags []string,
	client akeyless_api.V2ApiService) ([]string, []string, error) {
	ctx := context.Background()

	item := akeyless_api.GetTags{
		Name:  name,
		Token: &token,
	}

	oldTags, _, err := client.GetTags(ctx).Body(item).Execute()
	if err != nil {
		return nil, nil, err
	}

	if len(oldTags) == 0 {
		return newTags, nil, nil
	}
	add := difference(newTags, oldTags)
	remove := difference(oldTags, newTags)
	return add, remove, nil
}

// difference returns the elements in `a` that aren't in `b`.
func difference(a, b []string) []string {
	mb := make(map[string]struct{}, len(b))
	for _, x := range b {
		mb[x] = struct{}{}
	}
	var diff []string
	for _, x := range a {
		if _, found := mb[x]; !found {
			diff = append(diff, x)
		}
	}
	return diff
}

func GetSraWithDescribeItem(d *schema.ResourceData, path, token string, client akeyless_api.V2ApiService) error {

	ctx := context.Background()

	item := akeyless_api.DescribeItem{
		Name:         path,
		ShowVersions: akeyless_api.PtrBool(false),
		Token:        &token,
	}

	itemOut, _, err := client.DescribeItem(ctx).Body(item).Execute()
	if err != nil {
		return err
	}

	return GetSraFromItem(d, itemOut)
}

func GetSraFromItem(d *schema.ResourceData, item *akeyless_api.Item) error {

	if item.GetItemGeneralInfo().SecureRemoteAccessDetails == nil {
		return nil
	}

	itemType := *item.ItemType
	sra := item.GetItemGeneralInfo().SecureRemoteAccessDetails

	return GetSra(d, sra, itemType)
}

func SetSraHostProvider(d *schema.ResourceData, sra *akeyless_api.SecureRemoteAccess) error {
	if sra == nil {
		return d.Set("target", nil)
	}
	if err := d.Set("target", sra.GetTargets()); err != nil {
		return err
	}
	if hostProvider, ok := sra.GetHostProviderTypeOk(); ok {
		err := d.Set("host_provider", *hostProvider)
		if err != nil {
			return err
		}
	}
	if enforceHostsRestriction, ok := sra.GetEnforceHostsRestrictionOk(); ok {
		return d.Set("secure_access_enforce_hosts_restriction", *enforceHostsRestriction)
	}
	return nil
}

func GetSra(d *schema.ResourceData, sra *akeyless_api.SecureRemoteAccess, itemType string) error {
	var err error
	if sra == nil {
		return nil
	}

	if _, ok := sra.GetEnableOk(); ok {
		err = d.Set("secure_access_enable", strconv.FormatBool(sra.GetEnable()))
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetUrlOk(); ok {
		err = d.Set("secure_access_url", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetBastionApiOk(); ok {
		err = d.Set("secure_access_bastion_api", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetBastionSshOk(); ok {
		err = d.Set("secure_access_bastion_ssh", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetSshUserOk(); ok {
		if itemType == "STATIC_SECRET" {
			err = d.Set("secure_access_ssh_user", s)
			if err != nil {
				return err
			}
		} else { //cert-issuer
			err = d.Set("secure_access_ssh_creds_user", s)
			if err != nil {
				return err
			}
		}
	}

	// if s, ok := sra.GetIsCliOk(); ok && *s {
	// 	err = d.Set("secure_access_ssh_creds", s)
	// 	if err != nil {
	// 		return err
	// 	}
	// }

	if s, ok := sra.GetUseInternalBastionOk(); ok && *s {
		err = d.Set("secure_access_use_internal_bastion", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetNativeOk(); ok && *s {
		err = d.Set("secure_access_aws_native_cli", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetHostOk(); ok {
		if len(s) == 1 && (s)[0] == "" {
			s = []string{}
		}
		err = d.Set("secure_access_host", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetIsWebOk(); ok && *s {
		err = d.Set("secure_access_web", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetWebProxyOk(); ok && *s {
		err = d.Set("secure_access_web_proxy", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetIsolatedOk(); ok && *s {
		err = d.Set("secure_access_web_browsing", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetDomainOk(); ok {
		err = d.Set("secure_access_rdp_domain", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetRdpUserOk(); ok {
		err = d.Set("secure_access_rdp_user", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetAllowProvidingExternalUsernameOk(); ok && *s {
		err = d.Set("secure_access_allow_external_user", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetSchemaOk(); ok {
		err = d.Set("secure_access_db_schema", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetDbNameOk(); ok {
		err = d.Set("secure_access_db_name", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetAccountIdOk(); ok {
		err = d.Set("secure_access_aws_account_id", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetRegionOk(); ok {
		err = d.Set("secure_access_aws_region", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetBastionIssuerOk(); ok {
		err = d.Set("secure_access_certificate_issuer", s)
		if err != nil {
			return err
		}
	}

	if s, ok := sra.GetEndpointOk(); ok {
		err = d.Set("secure_access_cluster_endpoint", s)
		if err != nil {
			return err
		}
	}
	if s, ok := sra.GetDashboardUrlOk(); ok {
		err = d.Set("secure_access_dashboard_url", s)
		if err != nil {
			return err
		}
	}
	if s, ok := sra.GetAllowPortForwardingOk(); ok && *s {
		if err := setPortForwarding(d, *s); err != nil {
			return err
		}
	}

	return nil
}

func GetFieldjsonTagName(tag string, s interface{}) (fieldname string) {
	rt := reflect.TypeOf(s)
	if rt.Kind() != reflect.Struct {
		//panic("bad type")
		return ""
	}
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		v := strings.Split(f.Tag.Get("json"), ",")[0] // use split to ignore tag "options" like omitempty, etc.
		if v == tag {
			return f.Name
		}
	}
	return ""
}

func GetErrorOnUpdateParam(d *schema.ResourceData, paramNames []string) error {
	changed := []string{}

	for _, paramName := range paramNames {
		if d.HasChange(paramName) {
			// need to explicit rollback param due to unresolved bug in terraform:
			// https://github.com/hashicorp/terraform-provider-helm/issues/472
			old, _ := d.GetChange(paramName)
			d.Set(paramName, old)

			changed = append(changed, paramName)
		}
	}

	if len(changed) > 0 {
		changedParams := "\"" + strings.Join(changed, "\", \"") + "\""
		return fmt.Errorf("update of %s is not allowed", changedParams)
	}
	return nil
}

func ConvertNanoSecondsIntoDurationString(nano int64) string {
	nanoUnix := time.Unix(0, nano)
	duration := nanoUnix.Sub(time.Unix(0, 0))
	return duration.String()
}

func ReadAndEncodeFile(fileName string) (string, error) {
	bytes, err := os.ReadFile(fileName)
	if err != nil {
		return "", err
	}
	data := base64.StdEncoding.EncodeToString(bytes)
	if len(data) == 0 {
		return "", errors.New("")
	}
	return data, nil
}

func Base64Encode(input string) string {
	return base64.StdEncoding.EncodeToString([]byte(input))
}

func Base64Decode(input string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(input)
	return string(b), err
}

func EnsureLeadingSlash(path string) string {
	if len(path) != 0 && !strings.HasPrefix(path, "/") {
		return "/" + path
	}
	return path
}

func SetDataByPrefixSlash(d *schema.ResourceData, key, returnedValue, existValue string) error {
	if "/"+returnedValue == existValue || returnedValue == "/"+existValue {
		return d.Set(key, existValue)
	}
	return d.Set(key, returnedValue)
}

// SecondsToTimeString converts a total number of seconds to a formatted string like "1d2h3m4s".
func SecondsToTimeString(totalSeconds int) string {
	const secondsInAMinute = 60
	const secondsInAnHour = secondsInAMinute * 60
	const secondsInADay = secondsInAnHour * 24

	days := totalSeconds / secondsInADay
	remainSeconds := totalSeconds % secondsInADay

	hours := remainSeconds / secondsInAnHour
	remainSeconds %= secondsInAnHour

	minutes := remainSeconds / secondsInAMinute
	remainSeconds %= secondsInAMinute

	seconds := remainSeconds

	var result strings.Builder
	if days > 0 {
		result.WriteString(fmt.Sprintf("%dd", days))
	}
	if hours > 0 {
		result.WriteString(fmt.Sprintf("%dh", hours))
	}
	if minutes > 0 {
		result.WriteString(fmt.Sprintf("%dm", minutes))
	}
	if seconds > 0 || result.Len() == 0 {
		result.WriteString(fmt.Sprintf("%ds", seconds))
	}

	return result.String()
}

// TimeStringToSeconds converts a formatted time string like "365d", "8760h", "1d2h3m4s"
// back to total seconds. Returns -1 if the string cannot be parsed.
func TimeStringToSeconds(s string) int {
	total := 0
	current := 0
	for _, c := range s {
		if c >= '0' && c <= '9' {
			current = current*10 + int(c-'0')
		} else {
			switch c {
			case 'd':
				total += current * 86400
			case 'h':
				total += current * 3600
			case 'm':
				total += current * 60
			case 's':
				total += current
			default:
				return -1
			}
			current = 0
		}
	}
	if current > 0 {
		total += current
	}
	return total
}

func ExtractLogForwardingFormat(isJson bool) string {
	if isJson {
		return "json"
	}
	return "text"
}

func ReadExpirationEventInParam(expirationEvents []akeyless_api.CertificateExpirationEvent) []string {
	var expirationEventsList []string
	for _, e := range expirationEvents {
		seconds := e.GetSecondsBefore()
		days := seconds / 60 / 60 / 24
		expirationEventsList = append(expirationEventsList, strconv.FormatInt(days, 10))
	}
	return expirationEventsList
}

func ReadRotationEventInParam(expirationEvents []akeyless_api.NextAutoRotationEvent) []string {
	var expirationEventsList []string
	for _, e := range expirationEvents {
		seconds := e.GetSecondsBefore()
		days := seconds / 60 / 60 / 24
		expirationEventsList = append(expirationEventsList, strconv.FormatInt(days, 10))
	}
	return expirationEventsList
}

func ReadAuthExpirationEventInParam(expirationEvents []akeyless_api.AuthExpirationEvent) []string {
	var expirationEventsList []string
	for _, e := range expirationEvents {
		seconds := e.GetSecondsBefore()
		days := seconds / 60 / 60 / 24
		expirationEventsList = append(expirationEventsList, strconv.FormatInt(days, 10))
	}
	return expirationEventsList
}

// IsCICDEnv returns true if the test is running in Terraform CI/CD pipeline.
// Terraform CI/CD pipeline is using a restricted user that have 1 deny rule for some items path.
// This deny rule is reflected in the number of role rules that are returned (extra rule).
// Note:
// - except for this restriction, the user has an admin privileges.
// - the account is dedicated for terraform CI/CD pipeline tests and should not contain any sensitive data.
func IsCICDEnv() bool {
	if strings.ToLower(os.Getenv("GITHUB_ACTIONS")) == "true" {
		return true
	}
	return false
}

func HandleError(msg string, resp *http.Response, err error) error {
	return withResponseInfo(resp, handleError(nil, msg, resp, err, false))
}

func HandleReadError(d *schema.ResourceData, msg string, resp *http.Response, err error) error {
	return withResponseInfo(resp, handleError(d, msg, resp, err, true))
}

// APIError keeps the HTTP status code and Retry-After of a failed API call.
// Its message is the same as the wrapped error.
type APIError struct {
	StatusCode int
	RetryAfter time.Duration
	err        error
}

func (e *APIError) Error() string { return e.err.Error() }

func (e *APIError) Unwrap() error { return e.err }

// APIErrorFromMetadata builds an APIError. Its message stays err.Error().
func APIErrorFromMetadata(statusCode int, retryAfter time.Duration, err error) error {
	if err == nil {
		return nil
	}
	return &APIError{StatusCode: statusCode, RetryAfter: retryAfter, err: err}
}

// DiagnosticsFromErr keeps HTTP metadata in the diagnostic detail.
func DiagnosticsFromErr(err error) diag.Diagnostics {
	if err == nil {
		return nil
	}
	d := diag.Diagnostic{Severity: diag.Error, Summary: err.Error()}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		d.Detail = fmt.Sprintf("http_status=%d", apiErr.StatusCode)
		if apiErr.RetryAfter > 0 {
			d.Detail += " retry_after=" + apiErr.RetryAfter.String()
		}
	}
	return diag.Diagnostics{d}
}

func withResponseInfo(resp *http.Response, err error) error {
	if err == nil || resp == nil {
		return err
	}
	return APIErrorFromMetadata(resp.StatusCode, parseRetryAfter(resp.Header.Get("Retry-After")), err)
}

// parseRetryAfter reads a Retry-After header in seconds or as an HTTP date.
func parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if sec, err := strconv.ParseFloat(v, 64); err == nil && sec > 0 {
		return time.Duration(sec * float64(time.Second))
	}
	if when, err := http.ParseTime(v); err == nil {
		if d := time.Until(when); d > 0 {
			return d
		}
	}
	return 0
}

func handleError(d *schema.ResourceData, msg string, resp *http.Response, err error, cleanup bool) error {
	if err == nil {
		return nil
	}

	// err is informative
	var apiErr akeyless_api.GenericOpenAPIError
	if errors.As(err, &apiErr) {
		return fmt.Errorf("%s: %s", msg, string(apiErr.Body()))
	}

	// resp is informative
	if resp != nil && resp.Body != nil {
		if errorMsg, errRead := io.ReadAll(resp.Body); errRead == nil {
			return fmt.Errorf("%s: %s", msg, string(errorMsg))
		}
	}

	// not found
	if resp != nil && resp.StatusCode == http.StatusNotFound {
		if cleanup && d != nil {
			// The resource was deleted outside of the current Terraform workspace, so invalidate this resource
			d.SetId("")
		}
		return fmt.Errorf("%s: not found: %w", msg, err)
	}

	return fmt.Errorf("%s: %w", msg, err)
}

func ValidateEventForwarderUpdateParams(d *schema.ResourceData) error {
	paramsMustNotUpdate := []string{"runner_type", "every"}
	return GetErrorOnUpdateParam(d, paramsMustNotUpdate)
}

func SetCommonEventForwarderVars(d *schema.ResourceData, rOut *akeyless_api.NotiForwarder) error {
	if rOut.Paths != nil {
		err := setEventSourceLocations(d, rOut.Paths)
		if err != nil {
			return err
		}
	}
	if rOut.EventTypes != nil {
		err := d.Set("event_types", rOut.EventTypes)
		if err != nil {
			return err
		}
	}
	if rOut.ProtectionKey != nil {
		if !strings.Contains(*rOut.ProtectionKey, "__account-def-secrets-key__") {
			err := d.Set("key", *rOut.ProtectionKey)
			if err != nil {
				return err
			}
		}
	}
	if rOut.RunnerType != nil {
		err := d.Set("runner_type", *rOut.RunnerType)
		if err != nil {
			return err
		}
	}
	if rOut.TimespanInSeconds != nil {
		err := d.Set("every", fmt.Sprintf("%d", *rOut.TimespanInSeconds/3600))
		if err != nil {
			return err
		}
	}
	if rOut.Comment != nil {
		err := d.Set("description", *rOut.Comment)
		if err != nil {
			return err
		}
	}
	return nil
}

func setEventSourceLocations(d *schema.ResourceData, paths []string) error {
	if len(paths) == 0 {
		return nil
	}
	items := make([]string, 0)
	authMethods := make([]string, 0)
	targets := make([]string, 0)
	gateways := make([]string, 0)

	for _, path := range paths {
		if strings.HasPrefix(path, "item:") {
			items = append(items, strings.TrimPrefix(path, "item:"))
		} else if strings.HasPrefix(path, "auth_method:") {
			authMethods = append(authMethods, strings.TrimPrefix(path, "auth_method:"))
		} else if strings.HasPrefix(path, "target:") {
			targets = append(targets, strings.TrimPrefix(path, "target:"))
		} else if strings.HasPrefix(path, "gateway:") {
			gateways = append(gateways, strings.TrimPrefix(path, "gateway:"))
		}
	}

	currentItemsSet := d.Get("items_event_source_locations").(*schema.Set)
	currentItems := ExpandStringList(currentItemsSet.List())
	if areListsDifferent(currentItems, items) {
		err := d.Set("items_event_source_locations", items)
		if err != nil {
			return err
		}
	}

	currentAMSet := d.Get("auth_methods_event_source_locations").(*schema.Set)
	currentAM := ExpandStringList(currentAMSet.List())
	if areListsDifferent(currentAM, authMethods) {
		err := d.Set("auth_methods_event_source_locations", authMethods)
		if err != nil {
			return err
		}
	}

	currentTargetsSet := d.Get("targets_event_source_locations").(*schema.Set)
	currentTargets := ExpandStringList(currentTargetsSet.List())
	if areListsDifferent(currentTargets, targets) {
		err := d.Set("targets_event_source_locations", targets)
		if err != nil {
			return err
		}
	}

	// we can't set gateways_event_source_locations as input is URL list but output is ClusterId list
	gatewaysLen := d.Get("gateways_event_source_locations").(*schema.Set).Len()
	if gatewaysLen > 0 && gatewaysLen != len(gateways) {
		return fmt.Errorf("gateway event source locations should be set. Expected %d, got %d", gatewaysLen, len(gateways))
	}

	return nil
}

func areListsDifferent(a, b []string) bool {
	if len(a) != len(b) {
		return true
	}
	mapA := make(map[string]struct{}, len(a))
	for _, item := range a {
		mapA[EnsureLeadingSlash(item)] = struct{}{}
	}
	for _, itemB := range b {
		item := EnsureLeadingSlash(itemB)
		if _, exists := mapA[item]; !exists {
			return true
		}
		delete(mapA, item)
	}
	if len(mapA) > 0 {
		return true
	}
	return false
}

func GetOriginalProductTypeConvention(d *schema.ResourceData, productTypes []string) []string {
	productTypeSet := d.Get("product_type").(*schema.Set)
	origProductTypes := ExpandStringList(productTypeSet.List())
	for _, origProductType := range origProductTypes {
		if origProductType == "ca" {
			for j, productType := range productTypes {
				if productType == "cm" {
					productTypes[j] = origProductType
					break
				}
			}
		}
		if origProductType == "dp" {
			for j, productType := range productTypes {
				if productType == "adp" {
					productTypes[j] = origProductType
					break
				}
			}
		}
		if origProductType == "pm" {
			for j, productType := range productTypes {
				if productType == "apm" {
					productTypes[j] = origProductType
					break
				}
			}
		}
	}
	return productTypes
}

func GetItemNameByID(client akeyless_api.V2ApiService, token string, itemID int64) (string, error) {
	body := akeyless_api.DescribeItem{
		ItemId: &itemID,
		Token:  &token,
	}

	rOut, resp, err := client.DescribeItem(context.Background()).Body(body).Execute()
	if err != nil {
		return "", HandleError("can't resolve item name from id", resp, err)
	}

	if rOut.ItemName != nil {
		return *rOut.ItemName, nil
	}
	return "", nil
}

// PortForwardingFromConfig returns the port forwarding flag from either spelling:
// secure_access_allow_port_forwarding, or the deprecated secure_access_allow_port_forwading.
func PortForwardingFromConfig(d *schema.ResourceData) bool {
	newSet, _ := d.Get("secure_access_allow_port_forwarding").(bool)
	oldSet, _ := d.Get("secure_access_allow_port_forwading").(bool)
	return newSet || oldSet
}

// setPortForwarding stores the port forwarding flag in the spelling the configuration uses.
// With neither set (e.g. on import) both get it.
func setPortForwarding(d *schema.ResourceData, v bool) error {
	newSet, _ := d.Get("secure_access_allow_port_forwarding").(bool)
	oldSet, _ := d.Get("secure_access_allow_port_forwading").(bool)
	if newSet || !oldSet {
		if err := d.Set("secure_access_allow_port_forwarding", v); err != nil {
			return err
		}
	}
	if oldSet || !newSet {
		if err := d.Set("secure_access_allow_port_forwading", v); err != nil {
			return err
		}
	}
	return nil
}
