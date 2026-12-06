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

# Policy with block mode and basic endpoints
resource "stepsecurity_github_policy_store" "audit-policy" {
  owner         = "test-organization"
  policy_name   = "audit-policy"
  egress_policy = "block"
  allowed_endpoints = [
    "github.com:443",
    "api.github.com:443",
    "registry.npmjs.org:443"
  ]
}

# Policy with audit mode and custom endpoints
resource "stepsecurity_github_policy_store" "custom-policy" {
  owner         = "test-organization"
  policy_name   = "custom-policy"
  egress_policy = "audit"
  allowed_endpoints = [
    "github.com:443",
    "api.github.com:443",
    "registry.npmjs.org:443",
    "docker.io:443"
  ]
}

# Policy with block mode and a deny list instead of an allow list.
# denied_endpoints cannot be set together with allowed_endpoints.
# Unlike allowed_endpoints, denied_endpoints does not take a port -
# entries are hostnames only (e.g. "evil.example.com", not "evil.example.com:443").
resource "stepsecurity_github_policy_store" "denied-endpoints-policy" {
  owner         = "test-organization"
  policy_name   = "denied-endpoints-policy"
  egress_policy = "block"
  denied_endpoints = [
    "evil.example.com",
    "malware.example.org"
  ]
}

# Policy with lockdown enabled for all detections
resource "stepsecurity_github_policy_store" "lockdown-all" {
  owner         = "test-organization"
  policy_name   = "lockdown-all-policy"
  egress_policy = "block"
  allowed_endpoints = [
    "github.com:443",
    "api.github.com:443",
  ]

  lockdown = {
    enabled                   = true
    privileged_container      = true
    runner_worker_memory_read = true
    reverse_shell             = true
  }
}

# Policy with lockdown enabled for selected detections only
resource "stepsecurity_github_policy_store" "lockdown-selective" {
  owner         = "test-organization"
  policy_name   = "lockdown-selective-policy"
  egress_policy = "block"
  allowed_endpoints = [
    "github.com:443",
    "api.github.com:443",
  ]

  lockdown = {
    enabled       = true
    reverse_shell = true
  }
}

# Block policy that also turns on Secure Registry for the workflows it is
# attached to, using the tenant's Secure Registry policy as it is.
# Controls that are off in the tenant policy stay off for these workflows.
resource "stepsecurity_github_policy_store" "secure-registry-tenant" {
  owner         = "test-organization"
  policy_name   = "secure-registry-tenant-policy"
  egress_policy = "block"
  allowed_endpoints = [
    "github.com:443",
    "api.github.com:443",
  ]

  secure_registry = {
    enabled = true
    # ecosystems defaults to ["*"]: every ecosystem, including ones supported later.
  }
}

# Secure Registry with its own settings. Each setting left out uses the
# tenant's setting; each one set here applies to these workflows even if the
# tenant has that control off.
resource "stepsecurity_github_policy_store" "secure-registry-custom" {
  owner         = "test-organization"
  policy_name   = "secure-registry-custom-policy"
  egress_policy = "block"
  allowed_endpoints = [
    "github.com:443",
    "api.github.com:443",
  ]

  secure_registry = {
    enabled              = true
    ecosystems           = ["npm"]
    cooldown_days        = 7 # 0 to 30, 0 turns cooldown off
    cooldown_exemptions  = ["@my-org/*", "left-pad@1.3.1"]
    typosquatting        = true
    compromised_packages = true
    block_list           = true
    # Leave block_list_patterns out to use the tenant's saved patterns.
    block_list_patterns = ["bad-package@*"]
  }
}

# Base policy: endpoints shared by several policies.
# create_before_destroy lets a later apply remove this policy together with the
# references to it; without it Terraform deletes the base before it updates the
# policies that use it, and the API refuses to delete a base that is in use.
resource "stepsecurity_github_policy_store" "base" {
  owner         = "test-organization"
  policy_name   = "base-policy"
  egress_policy = "block"
  allowed_endpoints = [
    "github.com:443",
    "api.github.com:443",
  ]

  lifecycle {
    create_before_destroy = true
  }
}

# Policy that adds the endpoints of the base policy to its own.
# Referencing the base through its resource (instead of typing "base-policy")
# makes Terraform create the base first and, on destroy, delete it last.
# Limits: at most 3 base policies, all under the same owner and of the same list
# type as this policy (allow list or deny list), and one level deep (a base
# policy cannot have base policies of its own).
resource "stepsecurity_github_policy_store" "with-base" {
  owner         = "test-organization"
  policy_name   = "policy-with-base"
  egress_policy = "block"
  allowed_endpoints = [
    "registry.npmjs.org:443",
  ]
  base_policies = [stepsecurity_github_policy_store.base.policy_name]
}

# For importing existing github policy store policies to terraform state
import {
  to = stepsecurity_github_policy_store.audit-policy
  id = "test-organization:::audit-policy" # format is <owner>:::<policy_name>
}
