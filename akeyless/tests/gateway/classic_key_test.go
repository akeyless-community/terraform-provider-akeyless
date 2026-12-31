package gateway

import (
	"context"
	"fmt"
	"testing"

	akeyless_api "github.com/akeylesslabs/akeyless-go/v5"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/common"
	"github.com/akeylesslabs/terraform-provider-akeyless/akeyless/tests/testutils"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/resource"
	"github.com/stretchr/testify/require"
)

func TestClassicKey(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	name := "test_classic_key"
	itemPath := testPath(name)

	certPem, certDer := testutils.GenerateCertForTestWithKey(t, 1024, itemPath)

	config := fmt.Sprintf(`
		resource "akeyless_classic_key" "%v" {
			name 		= "%v"
			alg 		= "RSA2048"
			generate_self_signed_certificate 	= true
			certificate_ttl 					= 60
			certificate_common_name 			= "cn1"
			certificate_organization 			= "org1"
			certificate_country 				= "cntry1"
			certificate_locality 				= "local1"
			certificate_province 				= "prov1"
			tags 		= ["aaaa", "bbbb"]
			certificate_format = "der"
			auto_rotate = "false"
			expiration_event_in = ["15"]
		}
	`, name, itemPath)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_classic_key" "%v" {
			name 		= "%v"	
			alg 		= "RSA2048"
			generate_self_signed_certificate 	= true
			certificate_ttl 					= 60
			certificate_common_name 			= "cn1"
			certificate_organization 			= "org1"
			certificate_country 				= "cntry1"
			certificate_locality 				= "local1"
			certificate_province 				= "prov1"
			tags 		= ["cccc", "dddd"]
			description = "abcd"
			cert_file_data = "%v"
			certificate_format = "pem"
			auto_rotate = "true"
			rotation_interval = "9"
			rotation_event_in = ["4"]
			expiration_event_in = ["14"]
		}
	`, name, itemPath, certPem)

	configUpdate2 := fmt.Sprintf(`
		resource "akeyless_classic_key" "%v" {
			name 		= "%v"	
			alg 		= "RSA2048"
			generate_self_signed_certificate 	= true
			certificate_ttl 					= 60
			certificate_common_name 			= "cn1"
			certificate_organization 			= "org1"
			certificate_country 				= "cntry1"
			certificate_locality 				= "local1"
			certificate_province 				= "prov1"
			tags 		= ["cccc", "dddd"]
			description = "efgh"
			cert_file_data = "%v"
			certificate_format = "der"
			auto_rotate = "true"
			rotation_interval = "8"
			rotation_event_in = ["5"]
			expiration_event_in = ["11"]
		}
	`, name, itemPath, certDer)

	testutils.TestItemResource(t, providerFactories, itemPath, config, configUpdate, configUpdate2)
}

func TestClassicGpgKey(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	name := "test_classic_gpg_key"
	itemPath := testPath(name)

	config := fmt.Sprintf(`
		resource "akeyless_classic_key" "%v" {
			name 		= "%v"
			alg			= "GPG"
			gpg_alg 	= "RSA2048"
		}
	`, name, itemPath)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_classic_key" "%v" {
			name 		= "%v"	
			alg			= "GPG"
			gpg_alg 	= "RSA2048"
			description = "GPG"
		}
	`, name, itemPath)

	testutils.TestItemResource(t, providerFactories, itemPath, config, configUpdate)
}

func TestClassicAESKey(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	name := "test_classic_aes_key"
	itemPath := testPath(name)

	config := fmt.Sprintf(`
		resource "akeyless_classic_key" "%v" {
			name 		= "%v"
			alg			= "AES256GCM"
		}
	`, name, itemPath)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_classic_key" "%v" {
			name 		= "%v"	
			alg			= "AES256GCM"
			description = "AES"
		}
	`, name, itemPath)

	testutils.TestItemResource(t, providerFactories, itemPath, config, configUpdate)
}

func TestPkiResourceWithLocalGw(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	keyPath := testPath("test-dfc-for-pki-with-gw")
	testutils.CreateDfcKey(t, keyPath)
	defer testutils.DeleteItem(t, keyPath)

	name := "test-pki-resource-with-gw"
	itemPath := testPath(name)

	config := fmt.Sprintf(`
		resource "akeyless_pki_cert_issuer" "%v" {
			name 					= "%v"
			signer_key_name 		= "/%v"
			ttl                   	= "8760h"
			gw_cluster_url 			= "http://localhost:8000"
			destination_path      	= "/terraform-tests"
			allowed_domains       	= "domains"
			allowed_uri_sans      	= "uri_sans"
			allow_subdomains      	= true
			not_enforce_hostnames 	= false
			allow_any_name        	= true
			not_require_cn        	= true
			server_flag           	= true
			client_flag           	= true
			code_signing_flag     	= true
			key_usage             	= "KeyAgreement,KeyEncipherment"
			critical_key_usage    	= "false"
			organizational_units  	= "org1"
			country               	= "coun1"
			locality              	= "loca1"
			province              	= "prov1"
			street_address        	= "stre1"
			postal_code           	= "post1"
			protect_certificates  	= true
			enable_acme             = false
			expiration_event_in   	= ["1"]
			allowed_extra_extensions = "{\"1.2.3.4.5\":[\"value1\",\"value2\"],\"1.2.3.4.6\":[\"value3\",\"value4\"]}"
			allow_copy_ext_from_csr = true
			create_public_crl	 	= true
			create_private_crl	 	= true
			auto_renew			 	= true
			scheduled_renew			= 5
			description           	= "desc1"
			tags     			  	= ["t1", "t2"]
			delete_protection     	= "true"
		}
	`, name, itemPath, keyPath)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_pki_cert_issuer" "%v" {
			name 					= "%v"
			signer_key_name 		= "/%v"
			ttl                   	= "240h30m51s"
			gw_cluster_url 			= "http://localhost:8000"
			destination_path      	= "/terraform-tests"
			allowed_domains       	= "domain1,domain2"
			allowed_uri_sans      	= "uri_san1,uri_san2"
			allow_subdomains      	= false
			not_enforce_hostnames 	= true
			allow_any_name        	= false
			not_require_cn        	= true
			server_flag           	= false
			client_flag           	= false
			code_signing_flag     	= false
			key_usage             	= "DigitalSignature"
			critical_key_usage    	= "true"
			organizational_units  	= "org1,org2"
			country               	= "coun2"
			locality              	= "loca2"
			province              	= "prov2"
			street_address        	= "stre2"
			postal_code           	= "post2"
			protect_certificates  	= false
			enable_acme             = false
			expiration_event_in   	= []
			allowed_extra_extensions = "{\"1.2.3.4.5\":[\"value1\",\"value5\"]}"
			allow_copy_ext_from_csr = false
			create_public_crl	 	= false
			create_private_crl	 	= false
			auto_renew			 	= false
			scheduled_renew			= 6
			description           	= "desc2"
			tags     			  	= ["t1", "t3"]
		}
	`, name, itemPath, keyPath)

	testutils.TestItemResource(t, providerFactories, itemPath, config, configUpdate)
}

func TestPkiResourceWithLocalGwScep(t *testing.T) {
	testutils.SkipIfNoGateway(t)

	// scep requires a DFC RSA 2048 or 4096 signer key whose certificate is not a self-signed root
	// and includes the parent chain, so the signer is the intermediate key of a generated CA chain
	keyPath := createCaChainForScep(t, testPath("test-ca-chain-for-pki-scep"))

	name := "test-pki-resource-scep"
	itemPath := testPath(name)
	targetPath := testPath(name + "-azure-target")
	resourceName := "akeyless_pki_cert_issuer." + name

	config := fmt.Sprintf(`
		resource "akeyless_pki_cert_issuer" "%v" {
			name 					= "%v"
			signer_key_name 		= "%v"
			ttl                   	= "8760h"
			gw_cluster_url 			= "http://localhost:8000"
			allow_any_name        	= true
			create_private_crl	 	= true
			enable_scep 			= true
			scep_challenge_type 	= "static"
			scep_password 			= "scep-challenge-password-1"
		}
	`, name, itemPath, keyPath)

	configUpdate := fmt.Sprintf(`
		resource "akeyless_pki_cert_issuer" "%v" {
			name 					= "%v"
			signer_key_name 		= "%v"
			ttl                   	= "8760h"
			gw_cluster_url 			= "http://localhost:8000"
			allow_any_name        	= true
			create_private_crl	 	= false
			enable_scep 			= false
			scep_challenge_type 	= "static"
		}
	`, name, itemPath, keyPath)

	// the challenge type cannot be changed, so this replaces the issuer
	configDynamic := fmt.Sprintf(`
		resource "akeyless_target_azure" "scep" {
			name 			= "%v"
			tenant_id 		= "tenant"
			client_id 		= "client"
			client_secret 	= "secret"
		}
		resource "akeyless_pki_cert_issuer" "%v" {
			name 					= "%v"
			signer_key_name 		= "%v"
			ttl                   	= "8760h"
			gw_cluster_url 			= "http://localhost:8000"
			allow_any_name        	= true
			enable_scep 			= true
			scep_challenge_type 	= "dynamic"
			scep_azure_target 		= akeyless_target_azure.scep.name
		}
	`, targetPath, name, itemPath, keyPath)

	// deleting the issuer keeps its generated RA key
	t.Cleanup(func() { testutils.DeleteItemIfExists(t, itemPath+"-scep-ra-key") })

	resource.Test(t, resource.TestCase{
		ProviderFactories: providerFactories,
		Steps: []resource.TestStep{
			{
				Config: config,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckItemExistsRemotely(itemPath),
					resource.TestCheckResourceAttr(resourceName, "enable_scep", "true"),
					resource.TestCheckResourceAttr(resourceName, "scep_challenge_type", "static"),
				),
			},
			{
				Config: configUpdate,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckItemExistsRemotely(itemPath),
					resource.TestCheckResourceAttr(resourceName, "enable_scep", "false"),
					resource.TestCheckResourceAttr(resourceName, "scep_challenge_type", "static"),
				),
			},
			{
				Config: configDynamic,
				Check: resource.ComposeTestCheckFunc(
					testutils.CheckItemExistsRemotely(itemPath),
					resource.TestCheckResourceAttr(resourceName, "enable_scep", "true"),
					resource.TestCheckResourceAttr(resourceName, "scep_challenge_type", "dynamic"),
					resource.TestCheckResourceAttrPair(resourceName, "scep_azure_target", "akeyless_target_azure.scep", "name"),
					resource.TestCheckResourceAttrSet(resourceName, "scep_ra_key_name"),
				),
			},
		},
	})
}

// createCaChainForScep returns a DFC RSA 2048 key whose certificate is a pathLen 0 intermediate CA,
// with DigitalSignature, KeyEncipherment, CertSign and CRLSign key usages,
// with the parent chain, as a SCEP signer requires. It follows the server's own test setup:
// a root CA, a CA parent issuer on the root key, then an intermediate CA from that parent.
func createCaChainForScep(t *testing.T, chainName string) string {
	client, token := testutils.PrepareClient(t)
	ctx := context.Background()

	caBody := akeyless_api.GenerateCA{
		PkiChainName:   chainName,
		AllowedDomains: "scep-leaf.test",
		Ttl:            "1d",
		Token:          &token,
	}
	common.GetAkeylessPtr(&caBody.Alg, "RSA4096")
	common.GetAkeylessPtr(&caBody.KeyType, "dfc")
	common.GetAkeylessPtr(&caBody.MaxPathLen, 1)
	common.GetAkeylessPtr(&caBody.ExtendedKeyUsage, "serverauth,clientauth")
	common.GetAkeylessPtr(&caBody.SplitLevel, 2)

	caOut, res, err := client.GenerateCA(ctx).Body(caBody).Execute()
	if err != nil {
		require.Fail(t, common.HandleError("can't generate ca chain for test", res, err).Error())
	}
	t.Cleanup(func() {
		for _, name := range []string{
			caOut.GetIntermediateCertificateName(),
			caOut.GetIntermediateIssuerName(),
			caOut.GetIntermediateKeyName(),
			caOut.GetRootCertificateName(),
			caOut.GetRootIssuerName(),
			caOut.GetRootKeyName(),
		} {
			if name != "" {
				testutils.DeleteItemIfExists(t, name)
			}
		}
	})

	parentName := chainName + "-parent"
	parentBody := akeyless_api.CreatePKICertIssuer{
		Name:  parentName,
		Ttl:   "1d",
		Token: &token,
	}
	common.GetAkeylessPtr(&parentBody.SignerKeyName, caOut.GetRootKeyName())
	common.GetAkeylessPtr(&parentBody.AllowedDomains, "issued.example")
	common.GetAkeylessPtr(&parentBody.KeyUsage, "DigitalSignature,KeyEncipherment,CRLSign,KeyCertSign")
	common.GetAkeylessPtr(&parentBody.IsCa, true)
	common.GetAkeylessPtr(&parentBody.MaxPathLen, 1)
	_, res, err = client.CreatePKICertIssuer(ctx).Body(parentBody).Execute()
	if err != nil {
		require.Fail(t, common.HandleError("can't create parent ca issuer for test", res, err).Error())
	}
	t.Cleanup(func() { testutils.DeleteItemIfExists(t, parentName) })

	intermediateBody := akeyless_api.GenerateIntermediateCA{
		Name:  chainName + "-intermediate",
		Token: &token,
	}
	common.GetAkeylessPtr(&intermediateBody.ParentCaName, parentName)
	common.GetAkeylessPtr(&intermediateBody.Ttl, "12h")
	common.GetAkeylessPtr(&intermediateBody.AllowedDomains, "scep-leaf.test")
	common.GetAkeylessPtr(&intermediateBody.Alg, "RSA2048")
	common.GetAkeylessPtr(&intermediateBody.ExtendedKeyUsage, "serverauth,clientauth")
	common.GetAkeylessPtr(&intermediateBody.CommonName, "issued.example")
	common.GetAkeylessPtr(&intermediateBody.SplitLevel, 2)
	intermediateOut, res, err := client.GenerateIntermediateCA(ctx).Body(intermediateBody).Execute()
	if err != nil {
		require.Fail(t, common.HandleError("can't generate intermediate ca for test", res, err).Error())
	}
	t.Cleanup(func() {
		for _, name := range []string{intermediateOut.GetIssuerName(), intermediateOut.GetKeyName()} {
			if name != "" {
				testutils.DeleteItemIfExists(t, name)
			}
		}
	})

	return intermediateOut.GetKeyName()
}
