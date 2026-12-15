package stepsecurityapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// SlackNotificationMethodWebhook is the Slack delivery method an org uses unless
// it has opted into OAuth. The backend stores "" until OAuth is configured and
// only ever checks for "oauth", so "" and "webhook" behave identically.
const SlackNotificationMethodWebhook = "webhook"

type GitHubNotificationSettingsRequest struct {
	Owner string `json:"owner"`
	NotificationSettings
}

type NotificationSettings struct {
	SlackWebhookURL                   string `json:"slackWebhookURL"`
	TeamsWebhookURL                   string `json:"teamsWebhookURL"`
	Email                             string `json:"email"`
	NotifyWhenDomainBlocked           string `json:"notifyWhenDomainBlocked"`
	NotifyOnFileOverwrite             string `json:"notifyOnFileOverwrite"`
	NotifyWhenEndpointDiscovered      string `json:"notifyWhenEndpointDiscovered"`
	NotifyForHttpsDetections          string `json:"notifyForHttpsDetections"`
	NotifyForSecretsDetection         string `json:"notifyForSecretsDetection"`
	NotifyForArtifactSecretsDetection string `json:"notifyForArtifactSecretsDetection"`
	NotifyForImposterCommitsDetection string `json:"notifyForImposterCommitsDetection"`
	NotifyForSuspiciousNetworkCall    string `json:"notifyForSuspiciousNetworkCall"`
	NotifyForSuspiciousProcessEvents  string `json:"notifyForSuspiciousProcessEvents"`
	NotifyForHardenRunnerConfigChange string `json:"notifyForHardenRunnerConfigChanged"`
	NotifyForNonCompliantArtifacts    string `json:"notifyForNonCompliantArtifacts"`
	NotifyForBlockedRunPolicy         string `json:"notifyForBlockedRunPolicy"`
	NotifyForBaselineCheckFailures    string `json:"notifyForBaselineCheckFailures"` // PR Check failure notifications
	NotifyForRequiredCheckFailures    string `json:"notifyForRequiredCheckFailures"` // PR Check failure notifications
	NotifyForOptionalCheckFailures    string `json:"notifyForOptionalCheckFailures"` // PR Check failure notifications
	// PAT governance: one toggle per policy control, plus one for the
	// pre-expiry reminders. String "true"/"false" like every other toggle.
	NotifyForPATMaxAgeViolation        string `json:"notifyForPATMaxAgeViolation"`
	NotifyForPATNoExpiryViolation      string `json:"notifyForPATNoExpiryViolation"`
	NotifyForPATOverScopedViolation    string `json:"notifyForPATOverScopedViolation"`
	NotifyForPATUnusedViolation        string `json:"notifyForPATUnusedViolation"`
	NotifyForPATInactiveOwnerViolation string `json:"notifyForPATInactiveOwnerViolation"`
	NotifyForPATExpiryReminder         string `json:"notifyForPATExpiryReminder"`
	NotifyForPATNewToken               string `json:"notifyForPATNewToken"`
	NotifyForPATRevocation             string `json:"notifyForPATRevocation"`
	NotifyForPATAbuseDetection         string `json:"notifyForPATAbuseDetection"`
	NotifyForMaliciousFileDetection    string `json:"notifyForMaliciousFileDetection"`
	NotifyForSecretExfilDetection      string `json:"notifyForSecretExfilDetection"`
	SlackNotificationMethod            string `json:"slackNotificationMethod"`  // "webhook" (default) or "oauth"
	SlackChannelID                     string `json:"slackChannelID,omitempty"` // For OAuth: channel to post to
	// OrgThreatIntelLevel is the org's threat intel opt-in granularity:
	// "off", "all", "name" or "version". It is authoritative; the backend only
	// consults the three NotifyForCompromised* flags below when it is empty.
	OrgThreatIntelLevel string `json:"orgThreatIntelLevel"`
	// NotifyForCompromisedNPMInPR, NotifyForCompromisedPyPIInPR and
	// NotifyForCompromisedActionInWorkflow are the per-source flags that predate
	// OrgThreatIntelLevel. They are written from the same on/off as the level, the
	// way the console writes them, so backend paths that still read them agree
	// with the level.
	NotifyForCompromisedNPMInPR          string `json:"notifyForCompromisedNPMInPR"`
	NotifyForCompromisedPyPIInPR         string `json:"notifyForCompromisedPyPIInPR"`
	NotifyForCompromisedActionInWorkflow string `json:"notifyForCompromisedActionInWorkflow"`
	// NotificationProfiles are extra destinations on top of the channels above,
	// each receiving only its own events. Nil on a request leaves the stored
	// profiles alone; a list, empty included, replaces them.
	NotificationProfiles *[]NotificationProfile `json:"notificationChannels,omitempty"`
}

// NotificationProfile is one additional notification destination of an org,
// called a notification profile in the console and stored as a notification
// channel by the API.
type NotificationProfile struct {
	ID     string `json:"id,omitempty"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Target string `json:"target"`
	// Events holds org notification settings field names, such as
	// "notifyWhenDomainBlocked".
	Events []string `json:"events"`
	// OrgThreatIntelLevel is "off", "all", "name" or "version".
	OrgThreatIntelLevel string `json:"orgThreatIntelLevel,omitempty"`
}

// OrgThreatIntelLevelOff is the stored level of an org that has explicitly opted
// out of threat intel notifications. It is distinct from an empty level, which
// means the org never configured them and defaults to notifying about
// everything.
const OrgThreatIntelLevelOff = "off"

// OrgThreatIntelLevelFor builds the stored level from an on/off plus a
// granularity, so disabling always writes the explicit opt-out rather than
// clearing the field — an empty level would read back as opted in.
func OrgThreatIntelLevelFor(enabled bool, level string) string {
	if !enabled {
		return OrgThreatIntelLevelOff
	}
	return level
}

// OrgThreatIntelSubscription resolves a stored level into the on/off and
// granularity a configuration expresses.
//
// Org threat intel is opt-out: only an explicit "off" disables it, and an org
// that never configured it notifies about every incident. An empty or
// unrecognized level therefore reads as enabled at "all", matching the backend's
// gate and what the console displays.
//
// A disabled org has no stored granularity, so priorLevel stands in — otherwise
// `enabled = false, level = "name"` would drift on every refresh.
func OrgThreatIntelSubscription(stored, priorLevel string) (enabled bool, level string) {
	switch stored {
	case ThreatIntelLevelAll, ThreatIntelLevelName, ThreatIntelLevelVersion:
		return true, stored
	case OrgThreatIntelLevelOff:
		return false, priorLevel
	default:
		return true, ThreatIntelLevelAll
	}
}

func (c *APIClient) CreateNotificationSettings(ctx context.Context, notificationSettingsReq GitHubNotificationSettingsRequest) error {
	toWireChannels(&notificationSettingsReq.NotificationSettings)

	body, err := json.Marshal(notificationSettingsReq)
	if err != nil {
		return fmt.Errorf("failed to marshal notification settings: %w", err)
	}

	URI := fmt.Sprintf("%s/v1/github/%s/actions/runs/notification-settings", c.BaseURL, notificationSettingsReq.Owner)
	req, err := http.NewRequest("POST", URI, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	_, err = c.do(req)
	if err != nil {
		return fmt.Errorf("failed to create notification settings: %w", err)
	}

	return nil
}

func (c *APIClient) GetNotificationSettings(ctx context.Context, owner string) (*NotificationSettings, error) {
	URI := fmt.Sprintf("%s/v1/github/%s/actions/runs/notification-settings", c.BaseURL, owner)
	req, err := http.NewRequest("GET", URI, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	respBody, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to get notification settings: %w", err)
	}

	var notificationSettings NotificationSettings
	if err := json.Unmarshal(respBody, &notificationSettings); err != nil {
		return nil, fmt.Errorf("failed to unmarshal notification settings: %w", err)
	}
	fromWireChannels(&notificationSettings)

	return &notificationSettings, nil
}

func (c *APIClient) UpdateNotificationSettings(ctx context.Context, notificationSettingsReq GitHubNotificationSettingsRequest) error {
	return c.CreateNotificationSettings(ctx, notificationSettingsReq)
}

func (c *APIClient) DeleteNotificationSettings(ctx context.Context, owner string) error {

	deleteReq := GitHubNotificationSettingsRequest{
		Owner: owner,
		NotificationSettings: NotificationSettings{
			// Channels are left empty: CreateNotificationSettings turns them
			// into the backend's clear value.
			NotifyWhenDomainBlocked:            "false",
			NotifyOnFileOverwrite:              "false",
			NotifyWhenEndpointDiscovered:       "false",
			NotifyForHttpsDetections:           "false",
			NotifyForSecretsDetection:          "false",
			NotifyForArtifactSecretsDetection:  "false",
			NotifyForImposterCommitsDetection:  "false",
			NotifyForSuspiciousNetworkCall:     "false",
			NotifyForSuspiciousProcessEvents:   "false",
			NotifyForHardenRunnerConfigChange:  "false",
			NotifyForNonCompliantArtifacts:     "false",
			NotifyForBlockedRunPolicy:          "false",
			NotifyForBaselineCheckFailures:     "false",
			NotifyForRequiredCheckFailures:     "false",
			NotifyForOptionalCheckFailures:     "false",
			NotifyForPATMaxAgeViolation:        "false",
			NotifyForPATNoExpiryViolation:      "false",
			NotifyForPATOverScopedViolation:    "false",
			NotifyForPATUnusedViolation:        "false",
			NotifyForPATInactiveOwnerViolation: "false",
			NotifyForPATExpiryReminder:         "false",
			NotifyForPATNewToken:               "false",
			NotifyForPATRevocation:             "false",
			NotifyForPATAbuseDetection:         "false",
			NotifyForMaliciousFileDetection:    "false",
			NotifyForSecretExfilDetection:      "false",
			SlackNotificationMethod:            SlackNotificationMethodWebhook,
			// Threat intel is opt-out, so destroying has to write the explicit
			// "off": clearing the level would leave the org notifying about every
			// incident.
			OrgThreatIntelLevel:                  OrgThreatIntelLevelOff,
			NotifyForCompromisedNPMInPR:          "false",
			NotifyForCompromisedPyPIInPR:         "false",
			NotifyForCompromisedActionInWorkflow: "false",
			NotificationProfiles:                 &[]NotificationProfile{},
		},
	}

	return c.CreateNotificationSettings(ctx, deleteReq)
}

// toWireChannels encodes cleared channels for the org endpoint. It skips every
// empty field and keeps the stored value, so "" cannot clear a channel. The
// console sends emptySentinel instead, and every backend consumer treats that
// as unset.
func toWireChannels(s *NotificationSettings) {
	for _, v := range []*string{&s.SlackWebhookURL, &s.TeamsWebhookURL, &s.Email, &s.SlackChannelID} {
		if strings.TrimSpace(*v) == "" {
			*v = emptySentinel
		}
	}
	if s.SlackNotificationMethod == "" {
		s.SlackNotificationMethod = SlackNotificationMethodWebhook
	}
}

// fromWireChannels reverses toWireChannels so state never holds a backend
// placeholder. Blank values cover the " " earlier provider versions sent, and
// orgs that never set up OAuth have no stored method.
func fromWireChannels(s *NotificationSettings) {
	for _, v := range []*string{&s.SlackWebhookURL, &s.TeamsWebhookURL, &s.Email, &s.SlackChannelID} {
		*v = NormalizeNotificationChannel(*v)
	}
	s.SlackNotificationMethod = NormalizeSlackNotificationMethod(s.SlackNotificationMethod)
}

// NormalizeNotificationChannel maps every spelling of a cleared channel ("",
// " ", "empty") to "".
func NormalizeNotificationChannel(v string) string {
	if strings.TrimSpace(v) == "" {
		return ""
	}
	return unsentinel(v)
}

// NormalizeSlackNotificationMethod maps an unset method to the webhook default
// the backend applies.
func NormalizeSlackNotificationMethod(v string) string {
	if strings.TrimSpace(v) == "" {
		return SlackNotificationMethodWebhook
	}
	return v
}
