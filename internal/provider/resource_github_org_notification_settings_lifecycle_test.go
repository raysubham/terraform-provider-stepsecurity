package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// fakeGithubNotificationSettingsBackend stands in for the org notification
// settings API. The real handler builds a DynamoDB update expression that sets
// only the fields a request sends non-empty, so an omitted field keeps its
// stored value — which is what makes an omitted threat_intel block mean "leave
// the organization's setting alone". This fake reproduces exactly that rule.
type fakeGithubNotificationSettingsBackend struct {
	mu     sync.Mutex
	stored map[string]any
	writes int
	// profileWrites counts writes that carried notificationChannels, and ids
	// numbers the profile ids this fake assigns.
	profileWrites int
	ids           int
}

func newFakeGithubNotificationSettingsBackend(seed map[string]any) *fakeGithubNotificationSettingsBackend {
	stored := map[string]any{}
	for key, value := range seed {
		stored[key] = value
	}
	return &fakeGithubNotificationSettingsBackend{stored: stored}
}

func (b *fakeGithubNotificationSettingsBackend) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	// Path: /v1/github/{owner}/actions/runs/notification-settings
	if !strings.HasSuffix(req.URL.Path, "/actions/runs/notification-settings") {
		http.Error(w, "unexpected path: "+req.URL.Path, http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")

	b.mu.Lock()
	defer b.mu.Unlock()

	switch req.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(b.stored)

	case http.MethodPost:
		body, err := io.ReadAll(req.Body)
		if err != nil {
			http.Error(w, "unreadable body", http.StatusBadRequest)
			return
		}
		var incoming map[string]any
		if err := json.Unmarshal(body, &incoming); err != nil {
			http.Error(w, "unparseable body", http.StatusBadRequest)
			return
		}

		// Like the real handler, reject the whole write when a profile names an
		// event the API does not accept on profiles.
		if profiles, ok := incoming["notificationChannels"].([]any); ok {
			for i, p := range profiles {
				profile, _ := p.(map[string]any)
				events, _ := profile["events"].([]any)
				for _, event := range events {
					if name, _ := event.(string); !apiProfileEvents[name] {
						w.WriteHeader(http.StatusBadRequest)
						fmt.Fprintf(w, `{"message":"notification channel %d: unknown event %q"}`, i+1, name)
						return
					}
				}
			}
		}

		b.writes++
		for key, value := range incoming {
			if text, ok := value.(string); ok && text == "" {
				continue
			}
			b.stored[key] = value
		}

		// Like the real handler, a profile list replaces the stored one, and
		// new profiles get an id and an explicit "off" threat intel level.
		if _, ok := incoming["notificationChannels"]; ok {
			b.profileWrites++
			profiles, _ := b.stored["notificationChannels"].([]any)
			for _, p := range profiles {
				profile, _ := p.(map[string]any)
				if id, _ := profile["id"].(string); id == "" {
					b.ids++
					profile["id"] = fmt.Sprintf("profile-%d", b.ids)
				}
				if level, _ := profile["orgThreatIntelLevel"].(string); level == "" {
					profile["orgThreatIntelLevel"] = "off"
				}
			}
		}

		fmt.Fprint(w, `{}`)

	default:
		http.Error(w, "unexpected method "+req.Method, http.StatusMethodNotAllowed)
	}
}

func (b *fakeGithubNotificationSettingsBackend) storedString(key string) string {
	b.mu.Lock()
	defer b.mu.Unlock()

	text, _ := b.stored[key].(string)
	return text
}

func testAccGithubOrgNotificationSettings(t *testing.T, backend *fakeGithubNotificationSettingsBackend, steps ...resource.TestStep) {
	t.Helper()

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

// testAccGithubOrgNotificationSettingsSteps is testAccGithubOrgNotificationSettings
// for steps that pick their own provider, such as a released version.
func testAccGithubOrgNotificationSettingsSteps(t *testing.T, backend *fakeGithubNotificationSettingsBackend, steps ...resource.TestStep) {
	t.Helper()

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

	resource.Test(t, resource.TestCase{Steps: steps})
}

// githubOrgNotificationSettingsFixture renders the resource with an optional
// threat_intel block, so the omitted case exercises the same configuration
// otherwise.
func githubOrgNotificationSettingsFixture(threatIntel string) string {
	return fmt.Sprintf(`
resource "stepsecurity_github_org_notification_settings" "test" {
  owner = "step-terraform-tests"

  notification_channels = {
    email = "security@example.com"
  }

  notification_events = {
    domain_blocked          = true
    new_endpoint_discovered = true
  }
%s
}
`, threatIntel)
}

// TestAccGithubOrgNotificationSettingsThreatIntel writes a granularity and checks
// both what reaches the API and that the plan settles.
func TestAccGithubOrgNotificationSettingsThreatIntel(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)

	testAccGithubOrgNotificationSettings(t, backend, resource.TestStep{
		Config: githubOrgNotificationSettingsFixture(`
  threat_intel = {
    enabled = true
    level   = "name"
  }
`),
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.enabled", "true"),
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.level", "name"),
			func(*terraform.State) error {
				if got := backend.storedString("orgThreatIntelLevel"); got != "name" {
					return fmt.Errorf("orgThreatIntelLevel = %q, want %q", got, "name")
				}
				// The per-source flags predate the level and are mirrored from the
				// same on/off, so backend paths that still read them agree.
				for _, key := range []string{
					"notifyForCompromisedNPMInPR",
					"notifyForCompromisedPyPIInPR",
					"notifyForCompromisedActionInWorkflow",
				} {
					if got := backend.storedString(key); got != "true" {
						return fmt.Errorf("%s = %q, want %q", key, got, "true")
					}
				}
				return nil
			},
		),
	})
}

// TestAccGithubOrgNotificationSettingsThreatIntelDisabled pins the opt-out
// behaviour: disabling has to write the explicit "off", because an empty level
// reads back as notifying about everything. The configured level also has to
// survive, since a disabled org has no stored granularity.
func TestAccGithubOrgNotificationSettingsThreatIntelDisabled(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)

	testAccGithubOrgNotificationSettings(t, backend, resource.TestStep{
		Config: githubOrgNotificationSettingsFixture(`
  threat_intel = {
    enabled = false
    level   = "version"
  }
`),
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.enabled", "false"),
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.level", "version"),
			func(*terraform.State) error {
				if got := backend.storedString("orgThreatIntelLevel"); got != "off" {
					return fmt.Errorf("orgThreatIntelLevel = %q, want %q", got, "off")
				}
				if got := backend.storedString("notifyForCompromisedNPMInPR"); got != "false" {
					return fmt.Errorf("notifyForCompromisedNPMInPR = %q, want %q", got, "false")
				}
				return nil
			},
		),
	})
}

// TestAccGithubOrgNotificationSettingsThreatIntelOmittedAdopts covers the
// existing configurations that predate this attribute: omitting the block must
// leave the organization's setting untouched and adopt it into state, not
// overwrite it.
func TestAccGithubOrgNotificationSettingsThreatIntelOmittedAdopts(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(map[string]any{
		"orgThreatIntelLevel":         "version",
		"notifyForCompromisedNPMInPR": "true",
	})

	testAccGithubOrgNotificationSettings(t, backend, resource.TestStep{
		Config: githubOrgNotificationSettingsFixture(""),
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.enabled", "true"),
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.level", "version"),
			func(*terraform.State) error {
				if got := backend.storedString("orgThreatIntelLevel"); got != "version" {
					return fmt.Errorf("orgThreatIntelLevel = %q, want it left at %q", got, "version")
				}
				return nil
			},
		),
	})
}

// TestAccGithubOrgNotificationSettingsThreatIntelOmittedDefaultsOptOut checks the
// same omitted case against an organization that never configured threat intel:
// the backend notifies about everything, and state has to say so.
func TestAccGithubOrgNotificationSettingsThreatIntelOmittedDefaultsOptOut(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)

	testAccGithubOrgNotificationSettings(t, backend, resource.TestStep{
		Config: githubOrgNotificationSettingsFixture(""),
		Check: resource.ComposeAggregateTestCheckFunc(
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.enabled", "true"),
			resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.level", "all"),
			func(*terraform.State) error {
				if got := backend.storedString("orgThreatIntelLevel"); got != "" {
					return fmt.Errorf("orgThreatIntelLevel = %q, want it left unset", got)
				}
				return nil
			},
		),
	})
}

// TestAccGithubOrgNotificationSettingsThreatIntelUpdate changes the granularity
// and then turns it off.
func TestAccGithubOrgNotificationSettingsThreatIntelUpdate(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)

	testAccGithubOrgNotificationSettings(t, backend,
		resource.TestStep{
			Config: githubOrgNotificationSettingsFixture(`
  threat_intel = {
    enabled = true
    level   = "all"
  }
`),
		},
		resource.TestStep{
			Config: githubOrgNotificationSettingsFixture(`
  threat_intel = {
    enabled = true
    level   = "version"
  }
`),
			Check: resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.level", "version"),
		},
		resource.TestStep{
			Config: githubOrgNotificationSettingsFixture(`
  threat_intel = {
    enabled = false
  }
`),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "threat_intel.enabled", "false"),
				func(*terraform.State) error {
					if got := backend.storedString("orgThreatIntelLevel"); got != "off" {
						return fmt.Errorf("orgThreatIntelLevel = %q, want %q", got, "off")
					}
					return nil
				},
			),
		},
	)
}

// TestAccGithubOrgNotificationSettingsImportConsoleOrg imports an org set up in
// the console, which stores "empty" for a cleared channel and no Slack method
// until OAuth is configured, and checks that the plan stays empty and that
// clearing a channel still reaches the backend.
func TestAccGithubOrgNotificationSettingsImportConsoleOrg(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(map[string]any{
		"email":                        "security@example.com",
		"slackWebhookURL":              "empty",
		"teamsWebhookURL":              "empty",
		"notifyWhenDomainBlocked":      "true",
		"notifyWhenEndpointDiscovered": "true",
		"orgThreatIntelLevel":          "off",
	})

	config := githubOrgNotificationSettingsFixture("")
	testAccGithubOrgNotificationSettings(t, backend,
		resource.TestStep{
			Config:             config,
			ResourceName:       "stepsecurity_github_org_notification_settings.test",
			ImportState:        true,
			ImportStateId:      "step-terraform-tests",
			ImportStatePersist: true,
		},
		resource.TestStep{
			Config:   config,
			PlanOnly: true,
		},
		resource.TestStep{
			Config: strings.Replace(config, `email = "security@example.com"`, `slack_webhook_url = "https://hooks.slack.com/x"`, 1),
			Check: func(*terraform.State) error {
				if got := backend.storedString("email"); got != "empty" {
					return fmt.Errorf("email = %q, want the cleared value %q", got, "empty")
				}
				if got := backend.storedString("slackNotificationMethod"); got != "webhook" {
					return fmt.Errorf("slackNotificationMethod = %q, want %q", got, "webhook")
				}
				return nil
			},
		},
	)
}

// TestAccGithubOrgNotificationSettingsLegacyBlankChannels refreshes an org
// written by earlier provider versions, which stored " " for every cleared
// channel and for the Slack method on destroy, and checks the plan stays empty.
func TestAccGithubOrgNotificationSettingsLegacyBlankChannels(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(map[string]any{
		"email":                        "security@example.com",
		"slackWebhookURL":              " ",
		"teamsWebhookURL":              " ",
		"slackChannelID":               " ",
		"slackNotificationMethod":      " ",
		"notifyWhenDomainBlocked":      "true",
		"notifyWhenEndpointDiscovered": "true",
		"orgThreatIntelLevel":          "off",
	})

	config := githubOrgNotificationSettingsFixture("")
	testAccGithubOrgNotificationSettings(t, backend,
		resource.TestStep{
			Config:             config,
			ResourceName:       "stepsecurity_github_org_notification_settings.test",
			ImportState:        true,
			ImportStateId:      "step-terraform-tests",
			ImportStatePersist: true,
		},
		resource.TestStep{
			Config:   config,
			PlanOnly: true,
		},
	)
}

// TestAccGithubOrgNotificationSettingsLegacyClearSpellings keeps configurations
// that spelled a cleared channel the way earlier provider versions needed (" "
// or "empty", and an empty Slack method) planning clean, and checks the channel
// still reaches the backend as cleared.
func TestAccGithubOrgNotificationSettingsLegacyClearSpellings(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(map[string]any{
		"slackWebhookURL": "https://hooks.slack.com/old",
	})

	config := `
resource "stepsecurity_github_org_notification_settings" "test" {
  owner = "step-terraform-tests"

  notification_channels = {
    email                     = "security@example.com"
    slack_webhook_url         = " "
    teams_webhook_url         = "empty"
    slack_notification_method = ""
  }

  notification_events = {
    domain_blocked = true
  }
}
`
	testAccGithubOrgNotificationSettings(t, backend,
		resource.TestStep{
			Config: config,
			Check: func(*terraform.State) error {
				for _, key := range []string{"slackWebhookURL", "teamsWebhookURL", "slackChannelID"} {
					if got := backend.storedString(key); got != "empty" {
						return fmt.Errorf("%s = %q, want the cleared value %q", key, got, "empty")
					}
				}
				return nil
			},
		},
		resource.TestStep{
			Config:   config,
			PlanOnly: true,
		},
	)
}

// githubOrgNotificationSettingsReleasedProvider is the last release that wrote
// " " for cleared channels.
var githubOrgNotificationSettingsReleasedProvider = map[string]resource.ExternalProvider{
	"stepsecurity": {Source: "step-security/stepsecurity", VersionConstraint: "0.0.46"},
}

// TestAccGithubOrgNotificationSettingsUpgradeFromRelease applies with the last
// release, which stored " " for every channel left to its default, and checks
// that this version plans no changes for that state, before and after an apply.
func TestAccGithubOrgNotificationSettingsUpgradeFromRelease(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)
	config := githubOrgNotificationSettingsFixture("")

	testAccGithubOrgNotificationSettingsSteps(t, backend,
		resource.TestStep{
			ExternalProviders: githubOrgNotificationSettingsReleasedProvider,
			Config:            config,
			Check: func(*terraform.State) error {
				if got := backend.storedString("slackWebhookURL"); got != " " {
					return fmt.Errorf("released provider stored slackWebhookURL = %q, want %q", got, " ")
				}
				return nil
			},
		},
		resource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   config,
			PlanOnly:                 true,
		},
		resource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   strings.Replace(config, "domain_blocked          = true", "domain_blocked          = false", 1),
		},
		resource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   strings.Replace(config, "domain_blocked          = true", "domain_blocked          = false", 1),
			PlanOnly:                 true,
		},
	)
}

// githubOrgNotificationSettingsAddedToggle is a notification_events toggle
// added in schema version 3 and the API field it writes.
type githubOrgNotificationSettingsAddedToggle struct {
	name    string
	apiName string
}

// githubOrgNotificationSettingsAddedToggles are the toggles added in schema
// version 3. They adopt the organization's stored value when omitted.
var githubOrgNotificationSettingsAddedToggles = []githubOrgNotificationSettingsAddedToggle{
	{"pat_revocation", "notifyForPATRevocation"},
	{"pat_abuse_detected", "notifyForPATAbuseDetection"},
	{"malicious_file_detected", "notifyForMaliciousFileDetection"},
	{"secret_exfiltration_detected", "notifyForSecretExfilDetection"},
}

// githubOrgNotificationSettingsAddedTogglesFixture renders the resource with
// the given added toggles set; toggles missing from values are omitted.
func githubOrgNotificationSettingsAddedTogglesFixture(values map[string]bool) string {
	var lines strings.Builder
	for _, toggle := range githubOrgNotificationSettingsAddedToggles {
		if value, ok := values[toggle.name]; ok {
			fmt.Fprintf(&lines, "    %-28s = %t\n", toggle.name, value)
		}
	}
	return fmt.Sprintf(`
resource "stepsecurity_github_org_notification_settings" "test" {
  owner = "step-terraform-tests"

  notification_channels = {
    email = "security@example.com"
  }

  notification_events = {
    domain_blocked = true
%s  }
}
`, lines.String())
}

// githubOrgNotificationSettingsAllAddedToggles sets every added toggle to value.
func githubOrgNotificationSettingsAllAddedToggles(value bool) map[string]bool {
	values := map[string]bool{}
	for _, toggle := range githubOrgNotificationSettingsAddedToggles {
		values[toggle.name] = value
	}
	return values
}

// checkGithubOrgNotificationSettingsAddedToggles checks state and the stored
// API value of each toggle in want. An API value of "" stands for a field the
// backend never stored, which reads as false.
func checkGithubOrgNotificationSettingsAddedToggles(backend *fakeGithubNotificationSettingsBackend, want map[string]bool, wantAPI map[string]string) resource.TestCheckFunc {
	checks := []resource.TestCheckFunc{}
	for _, toggle := range githubOrgNotificationSettingsAddedToggles {
		toggle := toggle
		if value, ok := want[toggle.name]; ok {
			checks = append(checks, resource.TestCheckResourceAttr("stepsecurity_github_org_notification_settings.test", "notification_events."+toggle.name, fmt.Sprintf("%t", value)))
		}
		if value, ok := wantAPI[toggle.name]; ok {
			checks = append(checks, func(*terraform.State) error {
				if got := backend.storedString(toggle.apiName); got != value {
					return fmt.Errorf("%s = %q, want %q", toggle.apiName, got, value)
				}
				return nil
			})
		}
	}
	return resource.ComposeAggregateTestCheckFunc(checks...)
}

// apiValues renders want as the strings the API stores.
func apiValues(want map[string]bool) map[string]string {
	out := map[string]string{}
	for name, value := range want {
		out[name] = fmt.Sprintf("%t", value)
	}
	return out
}

// TestAccGithubOrgNotificationSettingsAddedToggles sets the added toggles to a
// different combination in each step, so every pair of toggles differs in at
// least one step and a toggle wired to another's API field fails.
func TestAccGithubOrgNotificationSettingsAddedToggles(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)

	first := map[string]bool{
		"pat_revocation":               false,
		"pat_abuse_detected":           true,
		"malicious_file_detected":      false,
		"secret_exfiltration_detected": true,
	}
	second := map[string]bool{
		"pat_revocation":               false,
		"pat_abuse_detected":           false,
		"malicious_file_detected":      true,
		"secret_exfiltration_detected": true,
	}

	testAccGithubOrgNotificationSettings(t, backend,
		resource.TestStep{
			Config: githubOrgNotificationSettingsAddedTogglesFixture(first),
			Check:  checkGithubOrgNotificationSettingsAddedToggles(backend, first, apiValues(first)),
		},
		resource.TestStep{
			Config:   githubOrgNotificationSettingsAddedTogglesFixture(first),
			PlanOnly: true,
		},
		resource.TestStep{
			Config: githubOrgNotificationSettingsAddedTogglesFixture(second),
			Check:  checkGithubOrgNotificationSettingsAddedToggles(backend, second, apiValues(second)),
		},
		resource.TestStep{
			Config:   githubOrgNotificationSettingsAddedTogglesFixture(second),
			PlanOnly: true,
		},
	)
}

// TestAccGithubOrgNotificationSettingsAddedTogglesOmittedAdopts creates the
// resource with the added toggles omitted for an organization that already
// has some of them switched on: their stored values are kept and adopted into
// state, and the plan settles.
func TestAccGithubOrgNotificationSettingsAddedTogglesOmittedAdopts(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(map[string]any{
		"notifyForPATRevocation":          "true",
		"notifyForPATAbuseDetection":      "false",
		"notifyForMaliciousFileDetection": "true",
		// notifyForSecretExfilDetection never stored: reads as off.
	})
	wantState := map[string]bool{
		"pat_revocation":               true,
		"pat_abuse_detected":           false,
		"malicious_file_detected":      true,
		"secret_exfiltration_detected": false,
	}
	wantAPI := map[string]string{
		"pat_revocation":               "true",
		"pat_abuse_detected":           "false",
		"malicious_file_detected":      "true",
		"secret_exfiltration_detected": "",
	}

	testAccGithubOrgNotificationSettings(t, backend,
		resource.TestStep{
			Config: githubOrgNotificationSettingsAddedTogglesFixture(nil),
			Check:  checkGithubOrgNotificationSettingsAddedToggles(backend, wantState, wantAPI),
		},
		resource.TestStep{
			Config:   githubOrgNotificationSettingsAddedTogglesFixture(nil),
			PlanOnly: true,
		},
	)
}

// TestAccGithubOrgNotificationSettingsAddedTogglesRemovedKeepsValue removes the
// added toggles from configuration after setting them: the plan is empty and
// the stored values stay as they were.
func TestAccGithubOrgNotificationSettingsAddedTogglesRemovedKeepsValue(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)
	on := githubOrgNotificationSettingsAllAddedToggles(true)

	testAccGithubOrgNotificationSettings(t, backend,
		resource.TestStep{
			Config: githubOrgNotificationSettingsAddedTogglesFixture(on),
			Check:  checkGithubOrgNotificationSettingsAddedToggles(backend, on, apiValues(on)),
		},
		resource.TestStep{
			Config:   githubOrgNotificationSettingsAddedTogglesFixture(nil),
			PlanOnly: true,
		},
		resource.TestStep{
			// Changing another event forces a write with the toggles omitted.
			Config: strings.Replace(githubOrgNotificationSettingsAddedTogglesFixture(nil), "domain_blocked = true", "domain_blocked = false", 1),
			Check:  checkGithubOrgNotificationSettingsAddedToggles(backend, on, apiValues(on)),
		},
	)
}

// TestAccGithubOrgNotificationSettingsAddedTogglesDestroy checks that the
// destroy at the end of the test writes "false" for every added toggle.
func TestAccGithubOrgNotificationSettingsAddedTogglesDestroy(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)
	on := githubOrgNotificationSettingsAllAddedToggles(true)

	testAccGithubOrgNotificationSettings(t, backend, resource.TestStep{
		Config: githubOrgNotificationSettingsAddedTogglesFixture(on),
		Check:  checkGithubOrgNotificationSettingsAddedToggles(backend, on, apiValues(on)),
	})

	for _, toggle := range githubOrgNotificationSettingsAddedToggles {
		if got := backend.storedString(toggle.apiName); got != "false" {
			t.Errorf("after destroy %s = %q, want %q", toggle.apiName, got, "false")
		}
	}
}

// githubOrgNotificationSettingsSchemaV2Provider is the last release with
// schema version 2, before the toggles added in version 3.
var githubOrgNotificationSettingsSchemaV2Provider = map[string]resource.ExternalProvider{
	"stepsecurity": {Source: "step-security/stepsecurity", VersionConstraint: "0.0.52"},
}

// TestAccGithubOrgNotificationSettingsUpgradeFromSchemaV2 applies with the last
// release before the added toggles and checks that this version plans no
// changes for that state, then that the toggles can be switched on.
func TestAccGithubOrgNotificationSettingsUpgradeFromSchemaV2(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(nil)
	config := githubOrgNotificationSettingsFixture("")
	on := githubOrgNotificationSettingsAllAddedToggles(true)

	testAccGithubOrgNotificationSettingsSteps(t, backend,
		resource.TestStep{
			ExternalProviders: githubOrgNotificationSettingsSchemaV2Provider,
			Config:            config,
		},
		resource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   config,
			PlanOnly:                 true,
		},
		resource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   githubOrgNotificationSettingsAddedTogglesFixture(on),
			Check:                    checkGithubOrgNotificationSettingsAddedToggles(backend, on, apiValues(on)),
		},
	)
}

// TestAccGithubOrgNotificationSettingsUpgradeFromSchemaV2InstallDefaults
// upgrades an organization seeded the way a new installation is, with secret
// exfiltration notifications on, and with the revocation digest switched on in
// the console. The last release never wrote either; this version must plan no
// changes for them and keep them on through the next apply.
func TestAccGithubOrgNotificationSettingsUpgradeFromSchemaV2InstallDefaults(t *testing.T) {
	backend := newFakeGithubNotificationSettingsBackend(map[string]any{
		"notifyWhenDomainBlocked":       "true",
		"notifyForSecretExfilDetection": "true",
		"notifyForPATRevocation":        "true",
	})
	config := githubOrgNotificationSettingsFixture("")
	kept := map[string]bool{
		"pat_revocation":               true,
		"pat_abuse_detected":           false,
		"malicious_file_detected":      false,
		"secret_exfiltration_detected": true,
	}
	// An omitted toggle keeps the value refreshed into state, so an update
	// writes the never-stored ones back as "false", which reads the same as
	// absent.
	keptAPI := map[string]string{
		"pat_revocation":               "true",
		"pat_abuse_detected":           "false",
		"malicious_file_detected":      "false",
		"secret_exfiltration_detected": "true",
	}

	testAccGithubOrgNotificationSettingsSteps(t, backend,
		resource.TestStep{
			ExternalProviders: githubOrgNotificationSettingsSchemaV2Provider,
			Config:            config,
		},
		resource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   config,
			PlanOnly:                 true,
		},
		resource.TestStep{
			// Changing another event forces a write with the toggles omitted.
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   strings.Replace(config, "domain_blocked          = true", "domain_blocked          = false", 1),
			Check:                    checkGithubOrgNotificationSettingsAddedToggles(backend, kept, keptAPI),
		},
		resource.TestStep{
			ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
			Config:                   strings.Replace(config, "domain_blocked          = true", "domain_blocked          = false", 1),
			PlanOnly:                 true,
		},
	)
}
