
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

# github repo notification settings for findings detected by stepsecurity.
resource "stepsecurity_github_org_notification_settings" "test-organization" {
  owner = "test-organization"
  notification_channels = {
    slack_webhook_url = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
    teams_webhook_url = "https://outlook.office.com/webhook/00000000-0000-0000-0000-000000000000@00000000-0000-0000-0000-000000000000/IncomingWebhook/00000000000000000000000000000000"
    email             = "step-security@step-security.com"
    # Optional: Configure Slack OAuth method for notifications
    slack_notification_method = "oauth"        # "webhook" (default) or "oauth"
    slack_channel_id          = "C01234567890" # Required when using OAuth method
  }
  notification_events = {
    domain_blocked                        = true
    file_overwrite                        = true
    new_endpoint_discovered               = true
    https_detections                      = true
    secrets_detected                      = true
    artifacts_secrets_detected            = true
    imposter_commits_detected             = true
    suspicious_network_call_detected      = true
    suspicious_process_events_detected    = true
    harden_runner_config_changes_detected = true
    non_compliant_artifact_detected       = false
    run_blocked_by_policy                 = false
    baseline_check_failures               = false
    required_check_failures               = false
    optional_check_failures               = false
    # PAT governance: violation alerts per control, plus pre-expiry reminders.
    pat_max_age_violation        = true
    pat_no_expiry_violation      = true
    pat_over_scoped_violation    = true
    pat_unused_violation         = true
    pat_inactive_owner_violation = true
    pat_expiry_reminder          = true
    pat_revocation               = true # digest of tokens revoked by policy
    pat_abuse_detected           = true
    malicious_file_detected      = true
    secret_exfiltration_detected = true
  }
  # Threat Intel notifications for compromised components found in this
  # organization's pull requests and workflows. Omit the block to leave the
  # organization's current setting alone — Threat Intel notifications are
  # opt-out, so an organization that has never configured them is notified about
  # every incident.
  #
  # Tenant-wide Threat Intel notifications are configured separately, on
  # stepsecurity_tenant_notification_settings.
  threat_intel = {
    enabled = true
    level   = "version" # all | name | version
  }

  # Additional destinations, each receiving only its own events, on top of the
  # channels above. Omit the list to leave profiles managed in the console
  # alone; set it to [] to remove them all.
  notification_profiles = [
    {
      name   = "Network detections"
      type   = "slack_webhook" # email | slack_webhook | slack_oauth | teams
      target = "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
      events = [
        "domain_blocked",
        "suspicious_network_call_detected",
        "https_detections",
      ]
    },
    {
      name   = "Policy and checks"
      type   = "teams"
      target = "https://outlook.office.com/webhook/00000000-0000-0000-0000-000000000000@00000000-0000-0000-0000-000000000000/IncomingWebhook/11111111111111111111111111111111"
      events = [
        "run_blocked_by_policy",
        "baseline_check_failures",
        "required_check_failures",
        "optional_check_failures",
      ]
    },
    {
      name               = "Secrets and supply chain"
      type               = "email"
      target             = "supply-chain@step-security.com"
      events             = ["secrets_detected", "artifacts_secrets_detected", "malicious_file_detected"]
      threat_intel_level = "version" # off (default) | all | name | version
    },
  ]
}


# For importing existing github org notification settings to terraform state
# this will be helpful to manage already set github org notification settings using terraform
# alternative to this is to use terraform import command
import {
  to = stepsecurity_github_org_notification_settings.test-organization
  id = "test-organization"
}
