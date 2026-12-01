terraform {
  required_providers {
    akeyless = {
      version = ">= 1.0.0"
      source  = "akeyless-community/akeyless"
    }
  }
}

provider "akeyless" {
  api_gateway_address = "https://api.akeyless.io"

  api_key_login {

//    access_id = ""
//    access_key = ""
  }

//  aws_iam_login {
//    access_id = ""
//  }

//  azure_ad_login {
//    access_id = ""
//  }

//  cert_login {
//    access_id = ""
//    cert_data = ""
//    key_data = ""
//  }

//  email_login {
//    admin_email = ""
//    admin_password = ""
//  }

//  gcp_login {
//    access_id = ""
//    audience = ""
//  }

//  jwt_login {
//    access_id = ""
//    jwt = ""
//  }

//  uid_login {
//    access_id = ""
//    uid_token = ""
//  }

  # Optional: default retry for all resources. A resource retry {} block overrides it.
  # See the Customized Retry guide.
  # retry {
  #   retry_on_status_codes = [429, 503]
  #   error_message_regex   = ["Too Many Requests"]
  # }
}

resource "akeyless_auth_method_api_key" "api_key" {
  name = "terraform-tests/auth-method-api-key-demo"
}

resource "akeyless_role" "role" {
  depends_on = [
    akeyless_auth_method_api_key.api_key
  ]
  name = "terraform-tests/demo-role"

  assoc_auth_method {
    am_name = akeyless_auth_method_api_key.api_key.id
    sub_claims = {
      "groups" = "developers,readers"
      "users" = "bob"
    }
  }

  rules {
    capability = ["read","list"]
    path = "/terraform-tests/*"
    rule_type = "auth-method-rule"
  }
}

resource "akeyless_static_secret" "secret" {
  path = "terraform-tests/secret"
  value = "this value was set from terraform"
}

data "akeyless_secret" "secret" {
  depends_on = [
    akeyless_static_secret.secret
  ]
  path = "terraform-tests/secret"
}

output "secret" {
  value = data.akeyless_secret.secret
  sensitive = true
}

output "auth_method" {
  value = akeyless_auth_method_api_key.api_key
  sensitive = true
}
