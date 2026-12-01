package no_gateway

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/tests/testutils"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/stretchr/testify/require"
)

// TestProviderJwtLoginFromEnvVars logs in with an empty provider block, using only
// AKEYLESS_ACCESS_ID and AKEYLESS_AUTH_JWT, and reads a secret (ASM-22203).
// Not parallel: it changes the login env vars for the provider.
func TestProviderJwtLoginFromEnvVars(t *testing.T) {
	secretPath := testPath("jwt-env-login-secret")
	amPath := testPath("jwt-env-login-am")
	rolePath := testPath("jwt-env-login-role")

	// A key pair: the auth method trusts the public key, the test signs the JWT with the private key.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Setup with the admin login.
	testutils.CreateSecret(t, &testutils.TestSecret{SecretName: secretPath, Value: "jwt-env-login-value"})
	t.Cleanup(func() { testutils.DeleteItemIfExists(t, secretPath) })
	accessID := createJwtAuthMethodWithRole(t, amPath, rolePath, secretPath, &key.PublicKey)

	// Login only from env vars: JWT access ID and JWT, no access key.
	t.Setenv("AKEYLESS_ACCESS_ID", accessID)
	t.Setenv("AKEYLESS_ACCESS_KEY", "")
	t.Setenv("AKEYLESS_AUTH_JWT", signJwt(t, key))

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: `
					provider "akeyless" {}

					data "akeyless_static_secret" "secret" {
						path = "` + secretPath + `"
					}
				`,
				Check: resource.TestCheckResourceAttr("data.akeyless_static_secret.secret", "value", "jwt-env-login-value"),
			},
		},
	})
}

// createJwtAuthMethodWithRole creates a JWT auth method that trusts publicKey, and a role
// that lets it read secretPath. It returns the auth method access ID.
func createJwtAuthMethodWithRole(t *testing.T, amPath, rolePath, secretPath string, publicKey *rsa.PublicKey) string {
	client, token := testutils.PrepareClient(t)
	ctx := context.Background()

	jwks, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "test",
		"n": base64.RawURLEncoding.EncodeToString(publicKey.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(publicKey.E)).Bytes()),
	}}})
	require.NoError(t, err)

	am, res, err := client.CreateAuthMethodOAuth2(ctx).Body(akeyless_api.CreateAuthMethodOAuth2{
		Name:             amPath,
		JwksJsonData:     akeyless_api.PtrString(base64.StdEncoding.EncodeToString(jwks)),
		UniqueIdentifier: "sub",
		Token:            &token,
	}).Execute()
	require.NoError(t, common.HandleError("can't create jwt auth method", res, err))
	t.Cleanup(func() { _ = testutils.DeleteAuthMethod(amPath, "oauth2") })

	_, res, err = client.CreateRole(ctx).Body(akeyless_api.CreateRole{Name: rolePath, Token: &token}).Execute()
	require.NoError(t, common.HandleError("can't create role", res, err))
	t.Cleanup(func() { _ = testutils.DeleteRole(rolePath) })

	_, res, err = client.SetRoleRule(ctx).Body(akeyless_api.SetRoleRule{
		RoleName: rolePath, Path: secretPath, Capability: []string{"read"}, Token: &token,
	}).Execute()
	require.NoError(t, common.HandleError("can't set role rule", res, err))

	_, res, err = client.AssocRoleAuthMethod(ctx).Body(akeyless_api.AssocRoleAuthMethod{
		RoleName: rolePath, AmName: amPath, Token: &token,
	}).Execute()
	require.NoError(t, common.HandleError("can't associate role with auth method", res, err))

	return am.GetAccessId()
}

// signJwt returns an RS256 JWT for subject "terraform-ci", valid for one hour.
func signJwt(t *testing.T, key *rsa.PrivateKey) string {
	enc := func(v any) string {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	now := time.Now().Unix()
	unsigned := enc(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "test"}) + "." +
		enc(map[string]any{"sub": "terraform-ci", "iat": now, "exp": now + 3600})

	hash := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	require.NoError(t, err)
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)
}
