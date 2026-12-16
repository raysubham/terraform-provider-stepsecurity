package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// fakeTenantNotificationsBackend stands in for the tenant notification settings
// API, reproducing the three behaviours of the real handler that the resource has
// to work around:
//
//   - the shared channels are assigned from the request on every write, whatever
//     the source, so an omitted channel is a cleared channel;
//   - slack_notification_method and slack_channel_id are only assigned when
//     non-empty, so they can be set but never cleared;
//   - source=tenant owns the threat intel and Developer MDM options and nothing
//     else, so the ADO options must survive a write.
//
// A non-empty plan after a clean apply against this backend is a provider-side
// round-trip defect.
type fakeTenantNotificationsBackend struct {
	mu     sync.Mutex
	stored fakeTenantNotificationRecord
	writes int
	// profileWrites counts writes that carried notification_channels, and ids
	// numbers the profile ids this fake assigns.
	profileWrites int
	ids           int
}

type fakeTenantNotificationRecord struct {
	Customer                string           `json:"customer"`
	Email                   string           `json:"email"`
	SlackWebhookURL         string           `json:"slack_webhook_url"`
	TeamsWebhookURL         string           `json:"teams_webhook_url"`
	SlackNotificationMethod string           `json:"slack_notification_method"`
	SlackChannelID          string           `json:"slack_channel_id"`
	ThreatIntel             json.RawMessage  `json:"threat_intel_notification_options,omitempty"`
	DeveloperMDM            json.RawMessage  `json:"developer_mdm_notification_options,omitempty"`
	ADO                     json.RawMessage  `json:"ado_notification_options,omitempty"`
	NotificationChannels    []map[string]any `json:"notification_channels,omitempty"`
}

func (b *fakeTenantNotificationsBackend) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	// Path: /v1/application/customers/{customer}/notifications
	parts := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
	if len(parts) != 5 || parts[4] != "notifications" {
		http.Error(w, "unexpected path: "+req.URL.Path, http.StatusNotFound)
		return
	}
	customer := parts[3]

	w.Header().Set("Content-Type", "application/json")

	b.mu.Lock()
	defer b.mu.Unlock()

	switch req.Method {
	case http.MethodGet:
		// The real handler answers 200 with a zero record for a tenant that has
		// never saved settings; it never 404s.
		_ = json.NewEncoder(w).Encode(b.stored)

	case http.MethodPut:
		source := req.URL.Query().Get("source")
		switch source {
		case "ado", "gitlab", "threat_intel", "tenant":
		default:
			http.Error(w, `{"message":"a 'source' query parameter with value is required"}`, http.StatusBadRequest)
			return
		}

		body, err := io.ReadAll(req.Body)
		if err != nil {
			http.Error(w, "unreadable body", http.StatusBadRequest)
			return
		}
		var incoming fakeTenantNotificationRecord
		if err := json.Unmarshal(body, &incoming); err != nil {
			http.Error(w, "unparseable body", http.StatusBadRequest)
			return
		}

		b.writes++
		b.stored.Customer = customer
		b.stored.Email = incoming.Email
		b.stored.SlackWebhookURL = incoming.SlackWebhookURL
		b.stored.TeamsWebhookURL = incoming.TeamsWebhookURL
		if incoming.SlackNotificationMethod != "" {
			b.stored.SlackNotificationMethod = incoming.SlackNotificationMethod
		}
		if incoming.SlackChannelID != "" {
			b.stored.SlackChannelID = incoming.SlackChannelID
		}
		if source == "tenant" || source == "threat_intel" {
			b.stored.ThreatIntel = incoming.ThreatIntel
		}
		if source == "tenant" {
			b.stored.DeveloperMDM = incoming.DeveloperMDM
		}

		// Like the real handler, a profile list (only accepted with
		// source=tenant) replaces the stored one, and new profiles get an id.
		var raw map[string]json.RawMessage
		_ = json.Unmarshal(body, &raw)
		if _, ok := raw["notification_channels"]; ok && source == "tenant" {
			b.profileWrites++
			for _, profile := range incoming.NotificationChannels {
				if id, _ := profile["id"].(string); id == "" {
					b.ids++
					profile["id"] = fmt.Sprintf("profile-%d", b.ids)
				}
			}
			b.stored.NotificationChannels = incoming.NotificationChannels
		}

		fmt.Fprint(w, `{"message":"Notification settings updated successfully"}`)

	default:
		http.Error(w, "unexpected method "+req.Method, http.StatusMethodNotAllowed)
	}
}

func testAccTenantNotificationSettings(t *testing.T, backend *fakeTenantNotificationsBackend, steps ...resource.TestStep) {
	t.Helper()

	// Resolve a Terraform CLI before enabling acceptance mode and pin it, so the
	// harness never falls back to downloading one. These tests are otherwise
	// hermetic — the backend is an httptest server — and skipping when no CLI is
	// installed keeps `go test ./...` offline.
	tfPath := os.Getenv("TF_ACC_TERRAFORM_PATH")
	if tfPath == "" {
		found, err := exec.LookPath("terraform")
		if err != nil {
			t.Skip("terraform CLI not found in PATH; set TF_ACC_TERRAFORM_PATH to run this test")
		}
		tfPath = found
	}

	server := httptest.NewServer(backend)
	t.Cleanup(server.Close)

	t.Setenv("TF_ACC", "1")
	t.Setenv("TF_ACC_TERRAFORM_PATH", tfPath)
	t.Setenv("STEP_SECURITY_API_BASE_URL", server.URL)
	t.Setenv("STEP_SECURITY_API_KEY", "test-key")
	t.Setenv("STEP_SECURITY_CUSTOMER", "tf-acc-test")

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

const tenantNotificationSettingsFullFixture = `
resource "stepsecurity_tenant_notification_settings" "test" {
  notification_channels = {
    email             = "security@example.com"
    slack_webhook_url = "https://hooks.slack.com/services/T/B/X"
  }

  threat_intel = {
    enabled = true
    level   = "version"
  }

  developer_mdm = {
    new_ides           = true
    new_ide_extensions = true
    suspicious_files   = true
  }
}
`

// TestAccTenantNotificationSettingsPlanIsEmptyAfterApply is the round-trip
// check: everything the provider writes has to come back in a form the
// configuration can produce.
func TestAccTenantNotificationSettingsPlanIsEmptyAfterApply(t *testing.T) {
	testAccTenantNotificationSettings(t, &fakeTenantNotificationsBackend{}, resource.TestStep{
		Config: tenantNotificationSettingsFullFixture,
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "notification_channels.email", "security@example.com"),
			resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "notification_channels.teams_webhook_url", ""),
			resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "threat_intel.enabled", "true"),
			resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "threat_intel.level", "version"),
			resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "developer_mdm.new_ides", "true"),
			resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "developer_mdm.config_changes", "false"),
		),
	})
}

// TestAccTenantNotificationSettingsUpdate changes the threat intel level and the
// subscribed events, then leaves the plan empty again.
func TestAccTenantNotificationSettingsUpdate(t *testing.T) {
	testAccTenantNotificationSettings(t, &fakeTenantNotificationsBackend{},
		resource.TestStep{Config: tenantNotificationSettingsFullFixture},
		resource.TestStep{
			Config: `
resource "stepsecurity_tenant_notification_settings" "test" {
  notification_channels = {
    email = "soc@example.com"
  }

  threat_intel = {
    enabled = true
    level   = "all"
  }

  developer_mdm = {
    config_changes = true
  }
}
`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "notification_channels.email", "soc@example.com"),
				// Dropping the webhook from the configuration clears it, because
				// the API assigns the channels from every write.
				resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "notification_channels.slack_webhook_url", ""),
				resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "threat_intel.level", "all"),
				resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "developer_mdm.new_ides", "false"),
				resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "developer_mdm.config_changes", "true"),
			),
		},
	)
}

// TestAccTenantNotificationSettingsAgentEvents enables the agent plugin,
// inactive device, agent hook and agent configuration events, on the tenant and
// on a profile. The API receives each under its own key, and the empty plan
// after apply shows each one reads back into state.
func TestAccTenantNotificationSettingsAgentEvents(t *testing.T) {
	backend := &fakeTenantNotificationsBackend{}

	testAccTenantNotificationSettings(t, backend, resource.TestStep{
		Config: `
resource "stepsecurity_tenant_notification_settings" "test" {
  notification_channels = {
    email = "security@example.com"
  }

  threat_intel = {
    enabled = false
  }

  developer_mdm = {
    new_agent_plugins    = true
    device_inactive      = true
    new_agent_hooks      = true
    agent_config_changes = true
  }

  notification_profiles = [
    {
      name                 = "AI agents"
      type                 = "email"
      target               = "ai-platform@example.com"
      developer_mdm_events = ["agent_config_changes"]
    },
  ]
}
`,
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr(tenantProfilesResource, "developer_mdm.new_agent_plugins", "true"),
			resource.TestCheckResourceAttr(tenantProfilesResource, "developer_mdm.device_inactive", "true"),
			resource.TestCheckResourceAttr(tenantProfilesResource, "developer_mdm.new_agent_hooks", "true"),
			resource.TestCheckResourceAttr(tenantProfilesResource, "developer_mdm.agent_config_changes", "true"),
			resource.TestCheckResourceAttr(tenantProfilesResource, "developer_mdm.new_ides", "false"),
			resource.TestCheckResourceAttr(tenantProfilesResource, "notification_profiles.0.developer_mdm_events.#", "1"),
			resource.TestCheckTypeSetElemAttr(tenantProfilesResource, "notification_profiles.0.developer_mdm_events.*", "agent_config_changes"),
			func(*terraform.State) error {
				backend.mu.Lock()
				defer backend.mu.Unlock()

				stored := string(backend.stored.DeveloperMDM)
				for _, want := range []string{
					`"new_agent_plugins":{"enabled":true}`,
					`"device_inactive":{"enabled":true}`,
					`"new_agent_hooks":{"enabled":true}`,
					`"agent_config_changes":{"enabled":true}`,
					`"new_ides":{"enabled":false}`,
				} {
					if !strings.Contains(stored, want) {
						return fmt.Errorf("API developer_mdm options %s are missing %s", stored, want)
					}
				}

				if len(backend.stored.NotificationChannels) != 1 {
					return fmt.Errorf("API holds %d profiles, want 1", len(backend.stored.NotificationChannels))
				}
				profile, _ := json.Marshal(backend.stored.NotificationChannels[0])
				for _, want := range []string{`"agent_config_changes":{"enabled":true}`, `"new_agent_hooks":{"enabled":false}`} {
					if !strings.Contains(string(profile), want) {
						return fmt.Errorf("API profile %s is missing %s", profile, want)
					}
				}
				return nil
			},
		),
	})
}

func tenantConfidenceLevelsFixture(tenantLevels, profileLevels string) string {
	tenant, profile := "", ""
	if tenantLevels != "" {
		tenant = "\n    suspicious_files_confidence_levels = " + tenantLevels
	}
	if profileLevels != "" {
		profile = "\n      suspicious_files_confidence_levels = " + profileLevels
	}
	return fmt.Sprintf(`
resource "stepsecurity_tenant_notification_settings" "test" {
  notification_channels = {
    email = "security@example.com"
  }

  threat_intel = {
    enabled = false
  }

  developer_mdm = {
    suspicious_files = true%s
  }

  notification_profiles = [
    {
      name                 = "Devices"
      type                 = "email"
      target               = "devices@example.com"
      developer_mdm_events = ["suspicious_files"]%s
    },
  ]
}
`, tenant, profile)
}

// checkStoredConfidenceLevels compares the suspicious_files levels the API
// holds, on the tenant and on its only profile, with the expected levels in
// any order. nil expects no levels.
func checkStoredConfidenceLevels(backend *fakeTenantNotificationsBackend, wantTenant, wantProfile []string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		backend.mu.Lock()
		defer backend.mu.Unlock()

		type options struct {
			SuspiciousFiles struct {
				ConfidenceLevels []string `json:"confidence_levels"`
			} `json:"suspicious_files"`
		}
		var tenant, profile options
		if err := json.Unmarshal(backend.stored.DeveloperMDM, &tenant); err != nil {
			return fmt.Errorf("unparseable developer_mdm options: %w", err)
		}
		if len(backend.stored.NotificationChannels) != 1 {
			return fmt.Errorf("API holds %d profiles, want 1", len(backend.stored.NotificationChannels))
		}
		raw, _ := json.Marshal(backend.stored.NotificationChannels[0]["developer_mdm_notification_options"])
		if err := json.Unmarshal(raw, &profile); err != nil {
			return fmt.Errorf("unparseable profile developer_mdm options: %w", err)
		}

		for _, c := range []struct {
			where     string
			got, want []string
		}{
			{"tenant", tenant.SuspiciousFiles.ConfidenceLevels, wantTenant},
			{"profile", profile.SuspiciousFiles.ConfidenceLevels, wantProfile},
		} {
			got, want := slices.Sorted(slices.Values(c.got)), slices.Sorted(slices.Values(c.want))
			if !slices.Equal(got, want) {
				return fmt.Errorf("API %s confidence levels = %v, want %v", c.where, c.got, c.want)
			}
		}
		return nil
	}
}

// TestAccTenantNotificationSettingsConfidenceLevels sets, changes and removes
// the suspicious file confidence levels on the tenant and on a profile. The
// harness's empty-plan check after each step covers the read path.
func TestAccTenantNotificationSettingsConfidenceLevels(t *testing.T) {
	backend := &fakeTenantNotificationsBackend{}

	testAccTenantNotificationSettings(t, backend,
		resource.TestStep{
			Config: tenantConfidenceLevelsFixture(`["high"]`, `["high", "medium"]`),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(tenantProfilesResource, "developer_mdm.suspicious_files_confidence_levels.#", "1"),
				resource.TestCheckTypeSetElemAttr(tenantProfilesResource, "developer_mdm.suspicious_files_confidence_levels.*", "high"),
				resource.TestCheckResourceAttr(tenantProfilesResource, "notification_profiles.0.suspicious_files_confidence_levels.#", "2"),
				resource.TestCheckTypeSetElemAttr(tenantProfilesResource, "notification_profiles.0.suspicious_files_confidence_levels.*", "medium"),
				checkStoredConfidenceLevels(backend, []string{"high"}, []string{"high", "medium"}),
			),
		},
		resource.TestStep{
			Config: tenantConfidenceLevelsFixture(`["medium", "low"]`, `["low"]`),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(tenantProfilesResource, "developer_mdm.suspicious_files_confidence_levels.#", "2"),
				resource.TestCheckResourceAttr(tenantProfilesResource, "notification_profiles.0.suspicious_files_confidence_levels.#", "1"),
				checkStoredConfidenceLevels(backend, []string{"medium", "low"}, []string{"low"}),
			),
		},
		resource.TestStep{
			Config: tenantConfidenceLevelsFixture("", ""),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckNoResourceAttr(tenantProfilesResource, "developer_mdm.suspicious_files_confidence_levels.#"),
				resource.TestCheckNoResourceAttr(tenantProfilesResource, "notification_profiles.0.suspicious_files_confidence_levels.#"),
				resource.TestCheckResourceAttr(tenantProfilesResource, "developer_mdm.suspicious_files", "true"),
				checkStoredConfidenceLevels(backend, nil, nil),
			),
		},
	)
}

// TestAccTenantNotificationSettingsConfidenceLevelsValidation fails at plan,
// before anything is written, for a level the API rejects and for an empty
// set, which would read back as not set and never settle.
func TestAccTenantNotificationSettingsConfidenceLevelsValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config string
		error  string
	}{
		{"unknown_tenant_level", tenantConfidenceLevelsFixture(`["critical"]`, ""), `value must\s+be\s+one\s+of`},
		{"unknown_profile_level", tenantConfidenceLevelsFixture("", `["High"]`), `value must\s+be\s+one\s+of`},
		{"empty_tenant_set", tenantConfidenceLevelsFixture(`[]`, ""), `at\s+least\s+1`},
		{"empty_profile_set", tenantConfidenceLevelsFixture("", `[]`), `at\s+least\s+1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := &fakeTenantNotificationsBackend{}

			testAccTenantNotificationSettings(t, backend, resource.TestStep{
				Config:      tc.config,
				ExpectError: regexp.MustCompile(tc.error),
			})

			if backend.writes != 0 {
				t.Errorf("an invalid configuration was written %d time(s)", backend.writes)
			}
		})
	}
}

// TestAccTenantNotificationSettingsDisabledLevelIsStable pins the one attribute
// the API does not persist. With no subscription there is no level to read back,
// so a configured level has to survive the refresh rather than snap to the
// schema default.
func TestAccTenantNotificationSettingsDisabledLevelIsStable(t *testing.T) {
	testAccTenantNotificationSettings(t, &fakeTenantNotificationsBackend{}, resource.TestStep{
		Config: `
resource "stepsecurity_tenant_notification_settings" "test" {
  notification_channels = {
    email = "security@example.com"
  }

  threat_intel = {
    enabled = false
    level   = "all"
  }

  developer_mdm = {
    suspicious_files = true
  }
}
`,
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "threat_intel.enabled", "false"),
			resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "threat_intel.level", "all"),
		),
	})
}

// TestAccTenantNotificationSettingsPreservesSlackMethod covers the attributes the
// API can set but not clear: omitting them has to leave the tenant's existing
// values alone and adopt them into state, not fight them on every plan.
func TestAccTenantNotificationSettingsPreservesSlackMethod(t *testing.T) {
	backend := &fakeTenantNotificationsBackend{
		stored: fakeTenantNotificationRecord{
			SlackNotificationMethod: "oauth",
			SlackChannelID:          "C0123456789",
		},
	}

	testAccTenantNotificationSettings(t, backend, resource.TestStep{
		Config: `
resource "stepsecurity_tenant_notification_settings" "test" {
  notification_channels = {
    email = "security@example.com"
  }

  threat_intel = {
    enabled = true
  }

  developer_mdm = {
    new_mcp_servers = true
  }
}
`,
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "notification_channels.slack_notification_method", "oauth"),
			resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "notification_channels.slack_channel_id", "C0123456789"),
			// level defaults to the most conservative setting when omitted.
			resource.TestCheckResourceAttr("stepsecurity_tenant_notification_settings.test", "threat_intel.level", "version"),
		),
	})
}

// TestAccTenantNotificationSettingsPreservesOtherSources checks that a write does
// not disturb the Azure DevOps options, which belong to their own source and are
// not managed here.
func TestAccTenantNotificationSettingsPreservesOtherSources(t *testing.T) {
	backend := &fakeTenantNotificationsBackend{
		stored: fakeTenantNotificationRecord{
			ADO: json.RawMessage(`{"new_endpoint_discovered":true,"file_overwrites":true}`),
		},
	}

	testAccTenantNotificationSettings(t, backend, resource.TestStep{
		Config: tenantNotificationSettingsFullFixture,
		Check: func(*terraform.State) error {
			backend.mu.Lock()
			defer backend.mu.Unlock()

			if backend.writes == 0 {
				return fmt.Errorf("expected the provider to write the tenant settings")
			}
			var ado struct {
				NewEndpointDiscovered bool `json:"new_endpoint_discovered"`
				FileOverwrites        bool `json:"file_overwrites"`
			}
			if err := json.Unmarshal(backend.stored.ADO, &ado); err != nil {
				return fmt.Errorf("ado options were not preserved: %w", err)
			}
			if !ado.NewEndpointDiscovered || !ado.FileOverwrites {
				return fmt.Errorf("ado options were overwritten: %+v", ado)
			}
			return nil
		},
	})
}

// TestAccTenantNotificationSettingsImport imports the tenant's existing record.
//
// ImportStateVerify is not used because it matches instances on an `id`
// attribute, and this resource has none: there is one record per tenant and the
// tenant comes from the provider, so there is nothing for an id to identify.
func TestAccTenantNotificationSettingsImport(t *testing.T) {
	backend := &fakeTenantNotificationsBackend{
		stored: fakeTenantNotificationRecord{
			Customer:                "tf-acc-test",
			Email:                   "security@example.com",
			SlackWebhookURL:         "https://hooks.slack.com/services/T/B/X",
			SlackNotificationMethod: "webhook",
			ThreatIntel:             json.RawMessage(`{"notify_on_version_match":true}`),
			DeveloperMDM:            json.RawMessage(`{"new_ides":{"enabled":true},"suspicious_files":{"enabled":true}}`),
		},
	}

	testAccTenantNotificationSettings(t, backend,
		resource.TestStep{Config: tenantNotificationSettingsFullFixture},
		resource.TestStep{
			ResourceName:  "stepsecurity_tenant_notification_settings.test",
			ImportState:   true,
			ImportStateId: "tf-acc-test",
			ImportStateCheck: func(states []*terraform.InstanceState) error {
				if len(states) != 1 {
					return fmt.Errorf("expected 1 imported instance, got %d", len(states))
				}
				for attribute, expected := range map[string]string{
					"notification_channels.email":                     "security@example.com",
					"notification_channels.slack_webhook_url":         "https://hooks.slack.com/services/T/B/X",
					"notification_channels.slack_notification_method": "webhook",
					"threat_intel.enabled":                            "true",
					"threat_intel.level":                              "version",
					"developer_mdm.new_ides":                          "true",
					"developer_mdm.suspicious_files":                  "true",
					"developer_mdm.config_changes":                    "false",
				} {
					if got := states[0].Attributes[attribute]; got != expected {
						return fmt.Errorf("imported %s = %q, want %q", attribute, got, expected)
					}
				}
				return nil
			},
		},
	)
}

// TestAccTenantNotificationSettingsDestroy checks that destroying the resource
// unsubscribes the tenant. The channels go with it: the API assigns them from
// every write, so there is no way to drop the subscriptions and keep them.
func TestAccTenantNotificationSettingsDestroy(t *testing.T) {
	backend := &fakeTenantNotificationsBackend{}

	testAccTenantNotificationSettings(t, backend, resource.TestStep{
		Config:  tenantNotificationSettingsFullFixture,
		Destroy: false,
	})

	// resource.Test destroys at the end of the case, so by here the delete has run.
	backend.mu.Lock()
	defer backend.mu.Unlock()

	if backend.stored.Email != "" || backend.stored.SlackWebhookURL != "" {
		t.Errorf("expected channels to be cleared, got %+v", backend.stored)
	}

	var threatIntel struct {
		NotifyOnPackageNameMatch bool `json:"notify_on_package_name_match"`
		NotifyOnVersionMatch     bool `json:"notify_on_version_match"`
		NotifyForAllIncidents    bool `json:"notify_for_all_incidents"`
	}
	if err := json.Unmarshal(backend.stored.ThreatIntel, &threatIntel); err != nil {
		t.Fatalf("unparseable stored threat intel options: %v", err)
	}
	if threatIntel.NotifyOnPackageNameMatch || threatIntel.NotifyOnVersionMatch || threatIntel.NotifyForAllIncidents {
		t.Errorf("expected the tenant to be unsubscribed from threat intel, got %+v", threatIntel)
	}

	developerMDM := map[string]struct {
		Enabled bool `json:"enabled"`
	}{}
	if err := json.Unmarshal(backend.stored.DeveloperMDM, &developerMDM); err != nil {
		t.Fatalf("unparseable stored developer MDM options: %v", err)
	}
	for event, subscription := range developerMDM {
		if subscription.Enabled {
			t.Errorf("expected %s to be unsubscribed", event)
		}
	}
}
