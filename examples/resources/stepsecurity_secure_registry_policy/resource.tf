terraform {
  required_providers {
    stepsecurity = {
      source = "step-security/stepsecurity"
    }
  }
}

provider "stepsecurity" {
  api_key  = "xxxxxxxx" # can also be set as env variable STEP_SECURITY_API_KEY
  customer = "abcdefg"  # can also be set as env variable STEP_SECURITY_CUSTOMER
}

# Enable all controls for the npm registry
resource "stepsecurity_secure_registry_policy" "npm_full" {
  registry = "npm"

  cooldown_control = {
    enabled        = true
    period_in_days = 7
    exemption_list = ["@babel/core@*", "react@1.2.3", "@scope/*", "lodash@4.17.21"]

    # Let the fixed version of a high or critical advisory skip the cooldown.
    auto_exempt_security_fixes = {
      enabled      = true
      min_severity = "high"
    }
  }

  compromised_packages_control = {
    enabled = true
  }

  typosquatting_control = {
    enabled        = true
    exemption_list = ["reactt", "lodashh"]
  }

  custom_block_list_control = {
    enabled  = true
    patterns = ["lodash@4.17.20", "@scope/*", "left-pad@*"]
  }

  npm_settings = {
    rewrite_tarball_urls = true

    # Optional, npm only. Placeholders are validated at plan time.
    block_message_template          = "False positive? Raise a PR against example-org/exclusions for {{package}} (control: {{control}})."
    hidden_versions_notice_template = "{{count}} of {{package}} hidden ({{details}}). Questions: #platform-security"
  }
}

# Enable only the compromised packages control
resource "stepsecurity_secure_registry_policy" "npm_compromised_only" {
  registry = "npm"

  compromised_packages_control = {
    enabled = true
  }
}

# Enable only the cooldown control with no exemptions
resource "stepsecurity_secure_registry_policy" "npm_cooldown_only" {
  registry = "npm"

  cooldown_control = {
    enabled        = true
    period_in_days = 3
  }
}

# For importing an existing npm registry policy into Terraform state
# alternative to this is to use the terraform import command
import {
  to = stepsecurity_secure_registry_policy.npm_full
  id = "npm"
}

# Enable all controls for the PyPI registry (npm_settings is npm-only, omitted here)
resource "stepsecurity_secure_registry_policy" "pypi_full" {
  registry = "pypi"

  cooldown_control = {
    enabled        = true
    period_in_days = 7
    exemption_list = ["requests@*", "django@1.*", "flask@3.0.3"]

    # Threshold by CVSS score instead of severity (set one or the other).
    auto_exempt_security_fixes = {
      enabled        = true
      min_cvss_score = 7.0
    }
  }

  compromised_packages_control = {
    enabled = true
  }

  # PyPI names are compared after normalization, so "Reqeusts_Lib" matches "reqeusts-lib".
  typosquatting_control = {
    enabled        = true
    exemption_list = ["reqeusts-lib"]
  }

  custom_block_list_control = {
    enabled  = false
    patterns = ["requests@2.25.0", "insecure-package@*"]
  }
}

# Enable only the compromised packages control for PyPI
resource "stepsecurity_secure_registry_policy" "pypi_compromised_only" {
  registry = "pypi"

  compromised_packages_control = {
    enabled = true
  }
}

# Enable only the cooldown control for PyPI with no exemptions
resource "stepsecurity_secure_registry_policy" "pypi_cooldown_only" {
  registry = "pypi"

  cooldown_control = {
    enabled        = true
    period_in_days = 3
  }
}

# For importing an existing PyPI registry policy into Terraform state
import {
  to = stepsecurity_secure_registry_policy.pypi_full
  id = "pypi"
}

# Enable all applicable controls for Maven Central (npm_settings is not applicable to maven)
resource "stepsecurity_secure_registry_policy" "maven_full" {
  registry = "maven"

  cooldown_control = {
    enabled        = true
    period_in_days = 7
  }

  compromised_packages_control = {
    enabled = true
  }

  # Maven exemptions are exact groupId:artifactId coordinates.
  typosquatting_control = {
    enabled        = true
    exemption_list = ["com.example:guava-utils"]
  }

  # Maven block list entries name the package as groupId:artifactId.
  custom_block_list_control = {
    enabled  = true
    patterns = ["org.example:legacy-lib@1.*"]
  }
}

# For importing an existing Maven registry policy into Terraform state
import {
  to = stepsecurity_secure_registry_policy.maven_full
  id = "maven"
}

# Enable all applicable controls for NuGet
# (typosquatting_control and npm_settings are not applicable to nuget)
resource "stepsecurity_secure_registry_policy" "nuget_full" {
  registry = "nuget"

  cooldown_control = {
    enabled        = true
    period_in_days = 7
  }

  compromised_packages_control = {
    enabled = true
  }

  custom_block_list_control = {
    enabled  = true
    patterns = ["Newtonsoft.Json@1*"]
  }

  # Optional, nuget only. Printed by dotnet restore, dotnet add package and nuget.exe.
  # Plain ASCII only; placeholders are validated at plan time.
  nuget_settings = {
    block_message_template = "False positive? Raise a PR against example-org/exclusions for {{package}}."
  }
}

# Go modules: cooldown, compromised packages, block list and go_settings.
# (typosquatting_control and npm_settings are not applicable to go)
resource "stepsecurity_secure_registry_policy" "go_full" {
  registry = "go"

  cooldown_control = {
    enabled        = true
    period_in_days = 7
  }

  compromised_packages_control = {
    enabled = true
  }

  custom_block_list_control = {
    enabled  = true
    patterns = ["github.com/example-org/legacy@*"]

    # Require released tags: refuse pseudo-versions and raw commit or branch revisions.
    block_pseudo_versions = ["*"]
  }

  go_settings = {
    proxy_checksum_db = false
  }
}

# RubyGems: typosquatting_control, npm_settings and go_settings are not applicable.
resource "stepsecurity_secure_registry_policy" "ruby_full" {
  registry = "ruby"

  cooldown_control = {
    enabled        = true
    period_in_days = 7
  }

  compromised_packages_control = {
    enabled = true
  }

  custom_block_list_control = {
    enabled  = true
    patterns = ["example-gem@*"]
  }
}

# Cargo (crates.io): block_yanked_versions is cargo-only.
resource "stepsecurity_secure_registry_policy" "cargo_full" {
  registry = "cargo"

  cooldown_control = {
    enabled        = true
    period_in_days = 7
  }

  compromised_packages_control = {
    enabled = true
  }

  custom_block_list_control = {
    enabled               = true
    patterns              = ["example-crate@*"]
    block_yanked_versions = true
  }
}

# For importing an existing NuGet registry policy into Terraform state
import {
  to = stepsecurity_secure_registry_policy.nuget_full
  id = "nuget"
}

# Composer (Packagist): typosquatting_control is not applicable.
resource "stepsecurity_secure_registry_policy" "packagist_full" {
  registry = "packagist"

  cooldown_control = {
    enabled        = true
    period_in_days = 7
    exemption_list = ["symfony/console@*"]
  }

  compromised_packages_control = {
    enabled = true
  }

  custom_block_list_control = {
    enabled  = true
    patterns = ["monolog/monolog@1.*"]
  }

  packagist_settings = {
    # Serve every zip through the secure registry so downloads are checked and cached.
    rewrite_dist_urls = true

    # Hide dev-* branch versions, except for these packages.
    block_dev_versions     = true
    dev_version_exemptions = ["example-org/*"]
  }
}

# Terraform providers and modules from registry.terraform.io.
# typosquatting_control and auto_exempt_security_fixes are not applicable.
# Patterns are <address>@<version> in lowercase, without "registry.terraform.io/":
# a provider is namespace/type, a module namespace/name/system.
resource "stepsecurity_secure_registry_policy" "terraform_full" {
  registry = "terraform"

  cooldown_control = {
    enabled        = true
    period_in_days = 7
    exemption_list = ["hashicorp/*@*", "terraform-aws-modules/vpc/aws@5.*"]
  }

  compromised_packages_control = {
    enabled = true
  }

  custom_block_list_control = {
    enabled  = true
    patterns = ["hashicorp/aws@4.*", "example-org/legacy/aws@*"]
  }
}

# For importing an existing Terraform registry policy into Terraform state
import {
  to = stepsecurity_secure_registry_policy.terraform_full
  id = "terraform"
}
