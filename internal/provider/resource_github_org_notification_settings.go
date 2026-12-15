package provider

import (
	"context"
	"encoding/json"
	"fmt"

	stepsecurityapi "github.com/step-security/terraform-provider-stepsecurity/internal/stepsecurity-api"
	"github.com/step-security/terraform-provider-stepsecurity/internal/utilities"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/objectplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// Ensure the implementation satisfies the expected interfaces.
var (
	_ resource.Resource                 = &GithubRepoNotificationSettingsResource{}
	_ resource.ResourceWithConfigure    = &GithubRepoNotificationSettingsResource{}
	_ resource.ResourceWithImportState  = &GithubRepoNotificationSettingsResource{}
	_ resource.ResourceWithUpgradeState = &GithubRepoNotificationSettingsResource{}
)

// NewOrderResource is a helper function to simplify the provider implementation.
func NewGithubRepoNotificationSettingsResource() resource.Resource {
	return &GithubRepoNotificationSettingsResource{}
}

// orderResource is the resource implementation.
type GithubRepoNotificationSettingsResource struct {
	client stepsecurityapi.Client
}

// Metadata returns the resource type name.
func (r *GithubRepoNotificationSettingsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_github_org_notification_settings"
}

// Schema defines the schema for the resource.
func (r *GithubRepoNotificationSettingsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		// Version 1 added the PAT toggles to notification_events, version 2 the
		// new-token alert and version 3 the revocation digest, token abuse,
		// malicious file and secret exfiltration toggles; UpgradeState backfills
		// them so states written by earlier releases plan no changes.
		Version: 3,
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
				Description: "The ID of the notification settings. This is the owner/organization name.",
			},
			"owner": schema.StringAttribute{
				Required:    true,
				Description: "The owner/organization name.",
			},
			"notification_channels": schema.SingleNestedAttribute{
				Required: true,
				Attributes: map[string]schema.Attribute{
					"slack_webhook_url": schema.StringAttribute{
						Optional:      true,
						Computed:      true,
						Description:   "The Slack webhook URL to receive notifications. If not provided, no notifications will be sent to Slack.",
						Default:       stringdefault.StaticString(""),
						PlanModifiers: []planmodifier.String{githubEquivalentStateForDefault(stepsecurityapi.NormalizeNotificationChannel)},
					},
					"teams_webhook_url": schema.StringAttribute{
						Optional:      true,
						Computed:      true,
						Description:   "The Microsoft Teams webhook URL to receive notifications. If not provided, no notifications will be sent to Microsoft Teams.",
						Default:       stringdefault.StaticString(""),
						PlanModifiers: []planmodifier.String{githubEquivalentStateForDefault(stepsecurityapi.NormalizeNotificationChannel)},
					},
					"email": schema.StringAttribute{
						Optional:      true,
						Computed:      true,
						Description:   "The email address to receive notifications. If not provided, no notifications will be sent to the email address.",
						Default:       stringdefault.StaticString(""),
						PlanModifiers: []planmodifier.String{githubEquivalentStateForDefault(stepsecurityapi.NormalizeNotificationChannel)},
					},
					"slack_channel_id": schema.StringAttribute{
						Optional:      true,
						Computed:      true,
						Description:   "The Slack channel ID to post notifications to when using OAuth method. Required when slack_notification_method is 'oauth'.",
						Default:       stringdefault.StaticString(""),
						PlanModifiers: []planmodifier.String{githubEquivalentStateForDefault(stepsecurityapi.NormalizeNotificationChannel)},
					},
					"slack_notification_method": schema.StringAttribute{
						Optional:      true,
						Computed:      true,
						Description:   "The method to use for sending Slack notifications. Valid values are 'webhook' (default) or 'oauth'.",
						Default:       stringdefault.StaticString(stepsecurityapi.SlackNotificationMethodWebhook),
						PlanModifiers: []planmodifier.String{githubEquivalentStateForDefault(stepsecurityapi.NormalizeSlackNotificationMethod)},
					},
				},
			},
			"notification_events": schema.SingleNestedAttribute{
				Attributes: map[string]schema.Attribute{
					"domain_blocked": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when outbound traffic to a domain is blocked.",
						Default:     booldefault.StaticBool(false),
					},
					"file_overwrite": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when source code file is overwritten",
						Default:     booldefault.StaticBool(false),
					},
					"new_endpoint_discovered": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when anomalous outbound call is discovered",
						Default:     booldefault.StaticBool(false),
					},
					"https_detections": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when anomalous HTTPS outbound call is discovered",
						Default:     booldefault.StaticBool(false),
					},
					"secrets_detected": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when secrets are detected in the build log",
						Default:     booldefault.StaticBool(false),
					},
					"artifacts_secrets_detected": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when secrets are detected in the build artifacts",
						Default:     booldefault.StaticBool(false),
					},
					"imposter_commits_detected": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when imposter commits are detected",
						Default:     booldefault.StaticBool(false),
					},
					"suspicious_network_call_detected": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when suspicious network calls are detected",
						Default:     booldefault.StaticBool(false),
					},
					"suspicious_process_events_detected": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when suspicious process events are detected",
						Default:     booldefault.StaticBool(false),
					},
					"harden_runner_config_changes_detected": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when harden runner config changes are detected",
						Default:     booldefault.StaticBool(false),
					},
					"non_compliant_artifact_detected": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when non-compliant artifacts are detected",
						Default:     booldefault.StaticBool(false),
					},
					"run_blocked_by_policy": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when a run policy is blocked",
						Default:     booldefault.StaticBool(false),
					},
					"baseline_check_failures": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when baseline PR checks fail",
						Default:     booldefault.StaticBool(false),
					},
					"required_check_failures": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when required PR checks fail",
						Default:     booldefault.StaticBool(false),
					},
					"optional_check_failures": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when optional PR checks fail",
						Default:     booldefault.StaticBool(false),
					},
					"pat_max_age_violation": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when a personal access token violates the PAT governance max-age control",
						Default:     booldefault.StaticBool(false),
					},
					"pat_no_expiry_violation": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when a personal access token violates the PAT governance no-expiration control",
						Default:     booldefault.StaticBool(false),
					},
					"pat_over_scoped_violation": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when a personal access token violates the PAT governance over-scoped control",
						Default:     booldefault.StaticBool(false),
					},
					"pat_unused_violation": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when a personal access token violates the PAT governance unused-token control",
						Default:     booldefault.StaticBool(false),
					},
					"pat_inactive_owner_violation": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when a personal access token belongs to an owner who is no longer an active organization member",
						Default:     booldefault.StaticBool(false),
					},
					"pat_expiry_reminder": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify with pre-expiry reminders for personal access tokens that are about to expire",
						Default:     booldefault.StaticBool(false),
					},
					"pat_new_token": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Description: "Notify when a new personal access token appears in the organization, for the token classes switched on in the PAT governance policy's notify_on_new_token setting",
						Default:     booldefault.StaticBool(false),
					},
					"pat_revocation": adoptedNotificationEventAttribute(
						"Send a digest when StepSecurity revokes personal access tokens by policy. Token users themselves are emailed according to the PAT governance policy.",
					),
					"pat_abuse_detected": adoptedNotificationEventAttribute(
						"Notify when abuse of a personal access token is detected, such as use from a new geography, a volume anomaly or use after a violation.",
					),
					"malicious_file_detected": adoptedNotificationEventAttribute(
						"Notify by email, Slack and Teams when a malicious file is detected in a repository.",
					),
					"secret_exfiltration_detected": adoptedNotificationEventAttribute(
						"Notify when a secret exfiltration attempt is detected.",
					),
				},
				Required: true,
			},
			"notification_profiles": orgProfilesSchemaAttribute(),
			"threat_intel": schema.SingleNestedAttribute{
				Optional: true,
				Computed: true,
				// Without this, an omitted block re-plans as unknown on every run
				// instead of keeping the value adopted from the API, so the plan
				// never settles.
				PlanModifiers: []planmodifier.Object{
					objectplanmodifier.UseStateForUnknown(),
				},
				MarkdownDescription: "The organization's Threat Intel notification subscription, covering compromised " +
					"components found in this organization's pull requests and workflows. Tenant-wide Threat Intel " +
					"notifications are configured separately, on `stepsecurity_tenant_notification_settings`.\n\n" +
					"Threat Intel notifications are opt-out: an organization that has never configured them is " +
					"notified about every incident. Omit this block to leave the organization's current setting " +
					"alone and adopt it into state.",
				Attributes: map[string]schema.Attribute{
					"enabled": schema.BoolAttribute{
						Required:            true,
						MarkdownDescription: "Whether the organization receives Threat Intel notifications at all.",
					},
					"level": schema.StringAttribute{
						Optional: true,
						Computed: true,
						Default:  stringdefault.StaticString(stepsecurityapi.ThreatIntelLevelAll),
						MarkdownDescription: "Which incidents warrant a notification, ignored when `enabled` is `false`: " +
							"`all` for every Threat Intel incident whether or not this organization is affected, " +
							"`name` only when this organization is affected by a compromised package matched by name at " +
							"any version, `version` only when this organization uses the exact compromised version. " +
							"Defaults to `all`, matching the opt-out default.",
						Validators: []validator.String{
							stringvalidator.OneOf(
								stepsecurityapi.ThreatIntelLevelAll,
								stepsecurityapi.ThreatIntelLevelName,
								stepsecurityapi.ThreatIntelLevelVersion,
							),
						},
					},
				},
			},
		},
	}
}

// githubThreatIntelAttrTypes defines the types for the threat_intel nested object.
var githubThreatIntelAttrTypes = map[string]attr.Type{
	"enabled": types.BoolType,
	"level":   types.StringType,
}

// Configure adds the provider configured client to the resource.
func (r *GithubRepoNotificationSettingsResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	// Add a nil check when handling ProviderData because Terraform
	// sets that data after it calls the ConfigureProvider RPC.
	if req.ProviderData == nil {
		return
	}

	client, ok := req.ProviderData.(stepsecurityapi.Client)

	if !ok || client == nil {
		resp.Diagnostics.AddError(
			"Unexpected Data Source Configure Type",
			fmt.Sprintf("Expected stepsecurityapi.Client, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)

		return
	}

	r.client = client
}

func (r *GithubRepoNotificationSettingsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	// The import ID should be the owner name
	owner := req.ID

	// Set the owner and ID in the state
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("owner"), owner)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), owner)...)

	// Now call Read to populate the rest of the state
	readReq := resource.ReadRequest{
		State: resp.State,
	}
	readResp := &resource.ReadResponse{
		State: resp.State,
	}

	r.Read(ctx, readReq, readResp)

	// Copy any diagnostics and updated state from Read
	resp.Diagnostics.Append(readResp.Diagnostics...)
	resp.State = readResp.State
}

type githubNotificationSettingsModel struct {
	ID                   types.String `tfsdk:"id"`
	Owner                types.String `tfsdk:"owner"`
	NotificationChannels types.Object `tfsdk:"notification_channels"`
	NotificationEvents   types.Object `tfsdk:"notification_events"`
	NotificationProfiles types.List   `tfsdk:"notification_profiles"`
	ThreatIntel          types.Object `tfsdk:"threat_intel"`
}

type githubThreatIntelModel struct {
	Enabled types.Bool   `tfsdk:"enabled"`
	Level   types.String `tfsdk:"level"`
}

type githubNotificationChannelsModel struct {
	SlackWebhookURL         types.String `tfsdk:"slack_webhook_url"`
	TeamsWebhookURL         types.String `tfsdk:"teams_webhook_url"`
	Email                   types.String `tfsdk:"email"`
	SlackChannelID          types.String `tfsdk:"slack_channel_id"`
	SlackNotificationMethod types.String `tfsdk:"slack_notification_method"`
}

type githubNotificationEventsModel struct {
	DomainBlocked                     types.Bool `tfsdk:"domain_blocked"`
	FileOverwrite                     types.Bool `tfsdk:"file_overwrite"`
	NewEndpointDiscovered             types.Bool `tfsdk:"new_endpoint_discovered"`
	HttpsDetections                   types.Bool `tfsdk:"https_detections"`
	SecretsDetected                   types.Bool `tfsdk:"secrets_detected"`
	ArtifactsSecretsDetected          types.Bool `tfsdk:"artifacts_secrets_detected"`
	ImposterCommitsDetected           types.Bool `tfsdk:"imposter_commits_detected"`
	SuspiciousNetworkCallDetected     types.Bool `tfsdk:"suspicious_network_call_detected"`
	SuspiciousProcessEventsDetected   types.Bool `tfsdk:"suspicious_process_events_detected"`
	HardenRunnerConfigChangesDetected types.Bool `tfsdk:"harden_runner_config_changes_detected"`
	NonCompliantArtifactDetected      types.Bool `tfsdk:"non_compliant_artifact_detected"`
	RunBlockedByPolicy                types.Bool `tfsdk:"run_blocked_by_policy"`
	BaselineCheckFailures             types.Bool `tfsdk:"baseline_check_failures"`
	RequiredCheckFailures             types.Bool `tfsdk:"required_check_failures"`
	OptionalCheckFailures             types.Bool `tfsdk:"optional_check_failures"`
	PATMaxAgeViolation                types.Bool `tfsdk:"pat_max_age_violation"`
	PATNoExpiryViolation              types.Bool `tfsdk:"pat_no_expiry_violation"`
	PATOverScopedViolation            types.Bool `tfsdk:"pat_over_scoped_violation"`
	PATUnusedViolation                types.Bool `tfsdk:"pat_unused_violation"`
	PATInactiveOwnerViolation         types.Bool `tfsdk:"pat_inactive_owner_violation"`
	PATExpiryReminder                 types.Bool `tfsdk:"pat_expiry_reminder"`
	PATNewToken                       types.Bool `tfsdk:"pat_new_token"`
	PATRevocation                     types.Bool `tfsdk:"pat_revocation"`
	PATAbuseDetected                  types.Bool `tfsdk:"pat_abuse_detected"`
	MaliciousFileDetected             types.Bool `tfsdk:"malicious_file_detected"`
	SecretExfiltrationDetected        types.Bool `tfsdk:"secret_exfiltration_detected"`
}

// Create creates the resource and sets the initial Terraform state.
func (r *GithubRepoNotificationSettingsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan githubNotificationSettingsModel
	diags := req.Plan.Get(ctx, &plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Extract notification channels
	var channels githubNotificationChannelsModel
	diags = plan.NotificationChannels.As(ctx, &channels, basetypes.ObjectAsOptions{})
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Extract notification events
	var events githubNotificationEventsModel
	diags = plan.NotificationEvents.As(ctx, &events, basetypes.ObjectAsOptions{})
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	request := stepsecurityapi.GitHubNotificationSettingsRequest{
		Owner: plan.Owner.ValueString(),
		NotificationSettings: stepsecurityapi.NotificationSettings{
			SlackWebhookURL:                    channels.SlackWebhookURL.ValueString(),
			TeamsWebhookURL:                    channels.TeamsWebhookURL.ValueString(),
			Email:                              channels.Email.ValueString(),
			SlackChannelID:                     channels.SlackChannelID.ValueString(),
			SlackNotificationMethod:            channels.SlackNotificationMethod.ValueString(),
			NotifyWhenDomainBlocked:            utilities.ConvertBoolToString(events.DomainBlocked.ValueBool()),
			NotifyOnFileOverwrite:              utilities.ConvertBoolToString(events.FileOverwrite.ValueBool()),
			NotifyWhenEndpointDiscovered:       utilities.ConvertBoolToString(events.NewEndpointDiscovered.ValueBool()),
			NotifyForHttpsDetections:           utilities.ConvertBoolToString(events.HttpsDetections.ValueBool()),
			NotifyForSecretsDetection:          utilities.ConvertBoolToString(events.SecretsDetected.ValueBool()),
			NotifyForArtifactSecretsDetection:  utilities.ConvertBoolToString(events.ArtifactsSecretsDetected.ValueBool()),
			NotifyForImposterCommitsDetection:  utilities.ConvertBoolToString(events.ImposterCommitsDetected.ValueBool()),
			NotifyForSuspiciousNetworkCall:     utilities.ConvertBoolToString(events.SuspiciousNetworkCallDetected.ValueBool()),
			NotifyForSuspiciousProcessEvents:   utilities.ConvertBoolToString(events.SuspiciousProcessEventsDetected.ValueBool()),
			NotifyForHardenRunnerConfigChange:  utilities.ConvertBoolToString(events.HardenRunnerConfigChangesDetected.ValueBool()),
			NotifyForNonCompliantArtifacts:     utilities.ConvertBoolToString(events.NonCompliantArtifactDetected.ValueBool()),
			NotifyForBlockedRunPolicy:          utilities.ConvertBoolToString(events.RunBlockedByPolicy.ValueBool()),
			NotifyForBaselineCheckFailures:     utilities.ConvertBoolToString(events.BaselineCheckFailures.ValueBool()),
			NotifyForRequiredCheckFailures:     utilities.ConvertBoolToString(events.RequiredCheckFailures.ValueBool()),
			NotifyForOptionalCheckFailures:     utilities.ConvertBoolToString(events.OptionalCheckFailures.ValueBool()),
			NotifyForPATMaxAgeViolation:        utilities.ConvertBoolToString(events.PATMaxAgeViolation.ValueBool()),
			NotifyForPATNoExpiryViolation:      utilities.ConvertBoolToString(events.PATNoExpiryViolation.ValueBool()),
			NotifyForPATOverScopedViolation:    utilities.ConvertBoolToString(events.PATOverScopedViolation.ValueBool()),
			NotifyForPATUnusedViolation:        utilities.ConvertBoolToString(events.PATUnusedViolation.ValueBool()),
			NotifyForPATInactiveOwnerViolation: utilities.ConvertBoolToString(events.PATInactiveOwnerViolation.ValueBool()),
			NotifyForPATExpiryReminder:         utilities.ConvertBoolToString(events.PATExpiryReminder.ValueBool()),
			NotifyForPATNewToken:               utilities.ConvertBoolToString(events.PATNewToken.ValueBool()),
			NotifyForPATRevocation:             adoptedNotificationEventToAPI(events.PATRevocation),
			NotifyForPATAbuseDetection:         adoptedNotificationEventToAPI(events.PATAbuseDetected),
			NotifyForMaliciousFileDetection:    adoptedNotificationEventToAPI(events.MaliciousFileDetected),
			NotifyForSecretExfilDetection:      adoptedNotificationEventToAPI(events.SecretExfiltrationDetected),
		},
	}

	r.applyThreatIntelToRequest(ctx, plan.ThreatIntel, &request.NotificationSettings, &resp.Diagnostics)
	request.NotificationProfiles = orgProfilesToAPI(ctx, plan.NotificationProfiles, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// Create notification settings in StepSecurity
	err := r.client.CreateNotificationSettings(ctx, request)
	if err != nil {
		resp.Diagnostics.AddError(
			"Unable to Create Notification Settings",
			err.Error(),
		)
		return
	}

	r.resolveComputedState(ctx, &plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// Set the ID (use owner as the unique identifier)
	plan.ID = types.StringValue(plan.Owner.ValueString())

	// Set state to fully populated data
	diags = resp.State.Set(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
}

// Read refreshes the Terraform state with the latest data.
func (r *GithubRepoNotificationSettingsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	// Get current state
	var state githubNotificationSettingsModel
	diags := req.State.Get(ctx, &state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Get notification settings from StepSecurity
	settings, err := r.client.GetNotificationSettings(ctx, state.Owner.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(
			"Unable to Read Notification Settings",
			err.Error(),
		)
		return
	}

	// Update state with latest data
	state.ID = types.StringValue(state.Owner.ValueString())

	// Keep a configured spelling of a cleared channel (" " or "empty", which
	// earlier provider versions needed) so it does not drift against "".
	var prior githubNotificationChannelsModel
	if !state.NotificationChannels.IsNull() && !state.NotificationChannels.IsUnknown() {
		resp.Diagnostics.Append(state.NotificationChannels.As(ctx, &prior, basetypes.ObjectAsOptions{})...)
		if resp.Diagnostics.HasError() {
			return
		}
	}

	// Create notification channels object
	channelsObj, _ := types.ObjectValue(
		map[string]attr.Type{
			"slack_webhook_url":         types.StringType,
			"teams_webhook_url":         types.StringType,
			"email":                     types.StringType,
			"slack_channel_id":          types.StringType,
			"slack_notification_method": types.StringType,
		},
		map[string]attr.Value{
			"slack_webhook_url":         githubChannelValue(prior.SlackWebhookURL, settings.SlackWebhookURL, stepsecurityapi.NormalizeNotificationChannel),
			"teams_webhook_url":         githubChannelValue(prior.TeamsWebhookURL, settings.TeamsWebhookURL, stepsecurityapi.NormalizeNotificationChannel),
			"email":                     githubChannelValue(prior.Email, settings.Email, stepsecurityapi.NormalizeNotificationChannel),
			"slack_channel_id":          githubChannelValue(prior.SlackChannelID, settings.SlackChannelID, stepsecurityapi.NormalizeNotificationChannel),
			"slack_notification_method": githubChannelValue(prior.SlackNotificationMethod, settings.SlackNotificationMethod, stepsecurityapi.NormalizeSlackNotificationMethod),
		},
	)
	state.NotificationChannels = channelsObj

	// Create notification events object
	eventsObj, _ := types.ObjectValue(
		map[string]attr.Type{
			"domain_blocked":                        types.BoolType,
			"file_overwrite":                        types.BoolType,
			"new_endpoint_discovered":               types.BoolType,
			"https_detections":                      types.BoolType,
			"secrets_detected":                      types.BoolType,
			"artifacts_secrets_detected":            types.BoolType,
			"imposter_commits_detected":             types.BoolType,
			"suspicious_network_call_detected":      types.BoolType,
			"suspicious_process_events_detected":    types.BoolType,
			"harden_runner_config_changes_detected": types.BoolType,
			"non_compliant_artifact_detected":       types.BoolType,
			"run_blocked_by_policy":                 types.BoolType,
			"baseline_check_failures":               types.BoolType,
			"required_check_failures":               types.BoolType,
			"optional_check_failures":               types.BoolType,
			"pat_max_age_violation":                 types.BoolType,
			"pat_no_expiry_violation":               types.BoolType,
			"pat_over_scoped_violation":             types.BoolType,
			"pat_unused_violation":                  types.BoolType,
			"pat_inactive_owner_violation":          types.BoolType,
			"pat_expiry_reminder":                   types.BoolType,
			"pat_new_token":                         types.BoolType,
			"pat_revocation":                        types.BoolType,
			"pat_abuse_detected":                    types.BoolType,
			"malicious_file_detected":               types.BoolType,
			"secret_exfiltration_detected":          types.BoolType,
		},
		map[string]attr.Value{
			"domain_blocked":                        types.BoolValue(utilities.ConvertStringToBool(settings.NotifyWhenDomainBlocked)),
			"file_overwrite":                        types.BoolValue(utilities.ConvertStringToBool(settings.NotifyOnFileOverwrite)),
			"new_endpoint_discovered":               types.BoolValue(utilities.ConvertStringToBool(settings.NotifyWhenEndpointDiscovered)),
			"https_detections":                      types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForHttpsDetections)),
			"secrets_detected":                      types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForSecretsDetection)),
			"artifacts_secrets_detected":            types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForArtifactSecretsDetection)),
			"imposter_commits_detected":             types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForImposterCommitsDetection)),
			"suspicious_network_call_detected":      types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForSuspiciousNetworkCall)),
			"suspicious_process_events_detected":    types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForSuspiciousProcessEvents)),
			"harden_runner_config_changes_detected": types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForHardenRunnerConfigChange)),
			"non_compliant_artifact_detected":       types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForNonCompliantArtifacts)),
			"run_blocked_by_policy":                 types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForBlockedRunPolicy)),
			"baseline_check_failures":               types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForBaselineCheckFailures)),
			"required_check_failures":               types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForRequiredCheckFailures)),
			"optional_check_failures":               types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForOptionalCheckFailures)),
			"pat_max_age_violation":                 types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForPATMaxAgeViolation)),
			"pat_no_expiry_violation":               types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForPATNoExpiryViolation)),
			"pat_over_scoped_violation":             types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForPATOverScopedViolation)),
			"pat_unused_violation":                  types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForPATUnusedViolation)),
			"pat_inactive_owner_violation":          types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForPATInactiveOwnerViolation)),
			"pat_expiry_reminder":                   types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForPATExpiryReminder)),
			"pat_new_token":                         types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForPATNewToken)),
			"pat_revocation":                        types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForPATRevocation)),
			"pat_abuse_detected":                    types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForPATAbuseDetection)),
			"malicious_file_detected":               types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForMaliciousFileDetection)),
			"secret_exfiltration_detected":          types.BoolValue(utilities.ConvertStringToBool(settings.NotifyForSecretExfilDetection)),
		},
	)
	state.NotificationEvents = eventsObj

	state.ThreatIntel = githubThreatIntelObject(settings.OrgThreatIntelLevel, githubPriorThreatIntelLevel(ctx, state.ThreatIntel), &resp.Diagnostics)
	state.NotificationProfiles = orgProfilesFromAPI(settings.NotificationProfiles, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// Set state to fully populated data
	diags = resp.State.Set(ctx, state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
}

// Update updates the resource and sets the updated Terraform state on success.
func (r *GithubRepoNotificationSettingsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan githubNotificationSettingsModel
	diags := req.Plan.Get(ctx, &plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Extract notification channels
	var channels githubNotificationChannelsModel
	diags = plan.NotificationChannels.As(ctx, &channels, basetypes.ObjectAsOptions{})
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Extract notification events
	var events githubNotificationEventsModel
	diags = plan.NotificationEvents.As(ctx, &events, basetypes.ObjectAsOptions{})
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	request := stepsecurityapi.GitHubNotificationSettingsRequest{
		Owner: plan.Owner.ValueString(),
		NotificationSettings: stepsecurityapi.NotificationSettings{
			SlackWebhookURL:                    channels.SlackWebhookURL.ValueString(),
			TeamsWebhookURL:                    channels.TeamsWebhookURL.ValueString(),
			Email:                              channels.Email.ValueString(),
			SlackChannelID:                     channels.SlackChannelID.ValueString(),
			SlackNotificationMethod:            channels.SlackNotificationMethod.ValueString(),
			NotifyWhenDomainBlocked:            utilities.ConvertBoolToString(events.DomainBlocked.ValueBool()),
			NotifyOnFileOverwrite:              utilities.ConvertBoolToString(events.FileOverwrite.ValueBool()),
			NotifyWhenEndpointDiscovered:       utilities.ConvertBoolToString(events.NewEndpointDiscovered.ValueBool()),
			NotifyForHttpsDetections:           utilities.ConvertBoolToString(events.HttpsDetections.ValueBool()),
			NotifyForSecretsDetection:          utilities.ConvertBoolToString(events.SecretsDetected.ValueBool()),
			NotifyForArtifactSecretsDetection:  utilities.ConvertBoolToString(events.ArtifactsSecretsDetected.ValueBool()),
			NotifyForImposterCommitsDetection:  utilities.ConvertBoolToString(events.ImposterCommitsDetected.ValueBool()),
			NotifyForSuspiciousNetworkCall:     utilities.ConvertBoolToString(events.SuspiciousNetworkCallDetected.ValueBool()),
			NotifyForSuspiciousProcessEvents:   utilities.ConvertBoolToString(events.SuspiciousProcessEventsDetected.ValueBool()),
			NotifyForHardenRunnerConfigChange:  utilities.ConvertBoolToString(events.HardenRunnerConfigChangesDetected.ValueBool()),
			NotifyForNonCompliantArtifacts:     utilities.ConvertBoolToString(events.NonCompliantArtifactDetected.ValueBool()),
			NotifyForBlockedRunPolicy:          utilities.ConvertBoolToString(events.RunBlockedByPolicy.ValueBool()),
			NotifyForBaselineCheckFailures:     utilities.ConvertBoolToString(events.BaselineCheckFailures.ValueBool()),
			NotifyForRequiredCheckFailures:     utilities.ConvertBoolToString(events.RequiredCheckFailures.ValueBool()),
			NotifyForOptionalCheckFailures:     utilities.ConvertBoolToString(events.OptionalCheckFailures.ValueBool()),
			NotifyForPATMaxAgeViolation:        utilities.ConvertBoolToString(events.PATMaxAgeViolation.ValueBool()),
			NotifyForPATNoExpiryViolation:      utilities.ConvertBoolToString(events.PATNoExpiryViolation.ValueBool()),
			NotifyForPATOverScopedViolation:    utilities.ConvertBoolToString(events.PATOverScopedViolation.ValueBool()),
			NotifyForPATUnusedViolation:        utilities.ConvertBoolToString(events.PATUnusedViolation.ValueBool()),
			NotifyForPATInactiveOwnerViolation: utilities.ConvertBoolToString(events.PATInactiveOwnerViolation.ValueBool()),
			NotifyForPATExpiryReminder:         utilities.ConvertBoolToString(events.PATExpiryReminder.ValueBool()),
			NotifyForPATNewToken:               utilities.ConvertBoolToString(events.PATNewToken.ValueBool()),
			NotifyForPATRevocation:             adoptedNotificationEventToAPI(events.PATRevocation),
			NotifyForPATAbuseDetection:         adoptedNotificationEventToAPI(events.PATAbuseDetected),
			NotifyForMaliciousFileDetection:    adoptedNotificationEventToAPI(events.MaliciousFileDetected),
			NotifyForSecretExfilDetection:      adoptedNotificationEventToAPI(events.SecretExfiltrationDetected),
		},
	}

	r.applyThreatIntelToRequest(ctx, plan.ThreatIntel, &request.NotificationSettings, &resp.Diagnostics)
	request.NotificationProfiles = orgProfilesToAPI(ctx, plan.NotificationProfiles, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// Update notification settings in StepSecurity
	err := r.client.UpdateNotificationSettings(ctx, request)
	if err != nil {
		resp.Diagnostics.AddError(
			"Unable to Update Notification Settings",
			err.Error(),
		)
		return
	}

	r.resolveComputedState(ctx, &plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// Set the ID (use owner as the unique identifier)
	plan.ID = types.StringValue(plan.Owner.ValueString())

	// Set state to fully populated data
	diags = resp.State.Set(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
}

// Delete deletes the resource and removes the Terraform state on success.
func (r *GithubRepoNotificationSettingsResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state githubNotificationSettingsModel
	diags := req.State.Get(ctx, &state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Delete notification settings in StepSecurity
	err := r.client.DeleteNotificationSettings(ctx, state.Owner.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(
			"Unable to Delete Notification Settings",
			err.Error(),
		)
		return
	}
}

// applyThreatIntelToRequest writes the threat intel block onto the request.
//
// An absent block leaves every threat intel field empty, which this API reads as
// "leave the organization's current value alone" — it only assigns the fields a
// request sends non-empty.
//
// The three per-source flags are written from the same on/off as the level, the
// way the console writes them, so backend paths that still read the flags agree
// with the authoritative level.
func (r *GithubRepoNotificationSettingsResource) applyThreatIntelToRequest(
	ctx context.Context,
	threatIntelObj types.Object,
	settings *stepsecurityapi.NotificationSettings,
	diags *diag.Diagnostics,
) {
	if threatIntelObj.IsNull() || threatIntelObj.IsUnknown() {
		return
	}

	var threatIntel githubThreatIntelModel
	diags.Append(threatIntelObj.As(ctx, &threatIntel, basetypes.ObjectAsOptions{})...)
	if diags.HasError() {
		return
	}

	enabled := threatIntel.Enabled.ValueBool()
	settings.OrgThreatIntelLevel = stepsecurityapi.OrgThreatIntelLevelFor(enabled, threatIntel.Level.ValueString())
	settings.NotifyForCompromisedNPMInPR = utilities.ConvertBoolToString(enabled)
	settings.NotifyForCompromisedPyPIInPR = utilities.ConvertBoolToString(enabled)
	settings.NotifyForCompromisedActionInWorkflow = utilities.ConvertBoolToString(enabled)
}

// resolveComputedState fills in, after a write, the values only the API can
// say: threat_intel and notification_profiles when the configuration omitted
// them (optional-and-computed, so unknown on create), and the ids of new
// profiles.
func (r *GithubRepoNotificationSettingsResource) resolveComputedState(
	ctx context.Context,
	plan *githubNotificationSettingsModel,
	diags *diag.Diagnostics,
) {
	needThreatIntel := plan.ThreatIntel.IsUnknown()
	needProfiles := profilesNeedReadBack(ctx, plan.NotificationProfiles, orgProfileAttrTypes)
	needEvents := adoptedNotificationEventsNeedReadBack(plan.NotificationEvents)
	if !needThreatIntel && !needProfiles && !needEvents {
		return
	}

	settings, err := r.client.GetNotificationSettings(ctx, plan.Owner.ValueString())
	if err != nil {
		diags.AddError("Unable to Read Back Notification Settings", err.Error())
		return
	}

	if needThreatIntel {
		plan.ThreatIntel = githubThreatIntelObject(settings.OrgThreatIntelLevel, stepsecurityapi.ThreatIntelLevelAll, diags)
	}
	if needProfiles {
		plan.NotificationProfiles = orgProfilesFromAPI(settings.NotificationProfiles, diags)
	}
	if needEvents {
		plan.NotificationEvents = adoptNotificationEvents(ctx, plan.NotificationEvents, settings, diags)
	}
}

// adoptedNotificationEvents maps each notification_events toggle that adopts
// the organization's stored value when omitted to the API field it reads.
//
// These toggles were added after the console could already set them, and
// secret exfiltration is switched on for every new installation, so a false
// default would turn them off on the first apply after an upgrade. Omitting one
// instead leaves the stored value alone: nothing is sent for it and the value
// is read back into state. The toggles added before them keep their false
// default.
var adoptedNotificationEvents = map[string]func(*stepsecurityapi.NotificationSettings) string{
	"pat_revocation":               func(s *stepsecurityapi.NotificationSettings) string { return s.NotifyForPATRevocation },
	"pat_abuse_detected":           func(s *stepsecurityapi.NotificationSettings) string { return s.NotifyForPATAbuseDetection },
	"malicious_file_detected":      func(s *stepsecurityapi.NotificationSettings) string { return s.NotifyForMaliciousFileDetection },
	"secret_exfiltration_detected": func(s *stepsecurityapi.NotificationSettings) string { return s.NotifyForSecretExfilDetection },
}

// adoptedNotificationEventAttribute is a notification_events toggle that keeps
// the organization's current value when omitted from configuration.
func adoptedNotificationEventAttribute(description string) schema.BoolAttribute {
	return schema.BoolAttribute{
		Optional: true,
		Computed: true,
		Description: description + " Omit to keep the organization's current setting, as configured in the " +
			"console; removing it from configuration likewise leaves the setting as it is. Set it to false to turn it off.",
		// Without this, an omitted toggle plans as unknown on every run instead
		// of keeping the value adopted from the API.
		PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
	}
}

// adoptedNotificationEventToAPI is the value sent for an adopted toggle: empty
// while it is unknown, which the API treats as "leave the stored value alone".
func adoptedNotificationEventToAPI(v types.Bool) string {
	if v.IsUnknown() || v.IsNull() {
		return ""
	}
	return utilities.ConvertBoolToString(v.ValueBool())
}

// adoptedNotificationEventsNeedReadBack reports whether any adopted toggle is
// still unknown after a write, which happens when it is omitted on create.
func adoptedNotificationEventsNeedReadBack(events types.Object) bool {
	if events.IsNull() || events.IsUnknown() {
		return false
	}
	attrs := events.Attributes()
	for name := range adoptedNotificationEvents {
		if v, ok := attrs[name]; ok && v.IsUnknown() {
			return true
		}
	}
	return false
}

// adoptNotificationEvents fills every unknown adopted toggle in events from the
// stored settings and leaves every other value as planned.
func adoptNotificationEvents(ctx context.Context, events types.Object, settings *stepsecurityapi.NotificationSettings, diags *diag.Diagnostics) types.Object {
	attrs := make(map[string]attr.Value, len(events.Attributes()))
	for name, value := range events.Attributes() {
		attrs[name] = value
	}
	for name, field := range adoptedNotificationEvents {
		if v, ok := attrs[name]; ok && v.IsUnknown() {
			attrs[name] = types.BoolValue(utilities.ConvertStringToBool(field(settings)))
		}
	}
	obj, objDiags := types.ObjectValue(events.AttributeTypes(ctx), attrs)
	diags.Append(objDiags...)
	return obj
}

// githubThreatIntelObject builds the threat_intel object from a stored level.
func githubThreatIntelObject(storedLevel, priorLevel string, diags *diag.Diagnostics) types.Object {
	enabled, level := stepsecurityapi.OrgThreatIntelSubscription(storedLevel, priorLevel)

	obj, objDiags := types.ObjectValue(githubThreatIntelAttrTypes, map[string]attr.Value{
		"enabled": types.BoolValue(enabled),
		"level":   types.StringValue(level),
	})
	diags.Append(objDiags...)

	return obj
}

// githubPriorThreatIntelLevel reads the level already in state, used when the
// organization is opted out and the API has no granularity to report. Falls back
// to the opt-out default so state written before threat intel was supported
// still refreshes cleanly.
func githubPriorThreatIntelLevel(ctx context.Context, threatIntelObj types.Object) string {
	if threatIntelObj.IsNull() || threatIntelObj.IsUnknown() {
		return stepsecurityapi.ThreatIntelLevelAll
	}

	var threatIntel githubThreatIntelModel
	if diags := threatIntelObj.As(ctx, &threatIntel, basetypes.ObjectAsOptions{}); diags.HasError() {
		return stepsecurityapi.ThreatIntelLevelAll
	}
	if level := threatIntel.Level.ValueString(); level != "" {
		return level
	}

	return stepsecurityapi.ThreatIntelLevelAll
}

// githubChannelValue returns the prior state value when it means the same as
// the value read from the API, and the API value otherwise.
func githubChannelValue(prior types.String, read string, normalize func(string) string) types.String {
	if !prior.IsNull() && !prior.IsUnknown() && normalize(prior.ValueString()) == read {
		return prior
	}
	return types.StringValue(read)
}

// githubEquivalentStateForDefault keeps the prior state value when the
// attribute is left to its default and the state value means the same thing.
// State written by earlier provider versions holds " " for a cleared channel
// and "" for an unset Slack method, so without this the new defaults would plan
// an update nobody asked for right after upgrading.
func githubEquivalentStateForDefault(normalize func(string) string) planmodifier.String {
	return githubEquivalentStateForDefaultModifier{normalize: normalize}
}

type githubEquivalentStateForDefaultModifier struct {
	normalize func(string) string
}

func (m githubEquivalentStateForDefaultModifier) Description(_ context.Context) string {
	return "Keeps the prior state value when the default means the same thing."
}

func (m githubEquivalentStateForDefaultModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (m githubEquivalentStateForDefaultModifier) PlanModifyString(_ context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if !req.ConfigValue.IsNull() || req.StateValue.IsNull() || req.StateValue.IsUnknown() || req.PlanValue.IsUnknown() || req.PlanValue.IsNull() {
		return
	}
	if m.normalize(req.StateValue.ValueString()) == m.normalize(req.PlanValue.ValueString()) {
		resp.PlanValue = req.StateValue
	}
}

// notificationEventsAddedToggles are the notification_events attributes added
// after the first release: in schema versions 1 (the PAT governance toggles),
// 2 (the new-token alert) and 3 (the revocation digest, token abuse,
// malicious file and secret exfiltration toggles). States written by earlier
// releases lack them, and a plan would otherwise add each one as false; the
// backend treats an absent toggle as off, so false is the faithful value. The
// version 3 toggles adopt the stored value when omitted, so the refresh that
// follows the upgrade replaces the backfilled false with what the API holds.
var notificationEventsAddedToggles = []string{
	"pat_max_age_violation",
	"pat_no_expiry_violation",
	"pat_over_scoped_violation",
	"pat_unused_violation",
	"pat_inactive_owner_violation",
	"pat_expiry_reminder",
	"pat_new_token",
	"pat_revocation",
	"pat_abuse_detected",
	"malicious_file_detected",
	"secret_exfiltration_detected",
}

// UpgradeState upgrades states written with schema versions 0 to 2; each only
// needs the missing toggles backfilled.
func (r *GithubRepoNotificationSettingsResource) UpgradeState(context.Context) map[int64]resource.StateUpgrader {
	return map[int64]resource.StateUpgrader{
		0: {StateUpgrader: upgradeGithubOrgNotificationSettingsStateBackfill},
		1: {StateUpgrader: upgradeGithubOrgNotificationSettingsStateBackfill},
		2: {StateUpgrader: upgradeGithubOrgNotificationSettingsStateBackfill},
	}
}

// upgradeGithubOrgNotificationSettingsStateBackfill adds the missing toggles to a
// state written by an earlier schema version and leaves every other value
// untouched.
func upgradeGithubOrgNotificationSettingsStateBackfill(ctx context.Context, req resource.UpgradeStateRequest, resp *resource.UpgradeStateResponse) {
	if req.RawState == nil || len(req.RawState.JSON) == 0 {
		return
	}
	upgraded, err := backfillNotificationEventsAddedToggles(req.RawState.JSON)
	if err != nil {
		resp.Diagnostics.AddError("Unable to Upgrade Notification Settings State", err.Error())
		return
	}
	schemaType := resp.State.Schema.Type().TerraformType(ctx)
	value, err := tftypes.ValueFromJSON(upgraded, schemaType)
	if err != nil {
		resp.Diagnostics.AddError("Unable to Upgrade Notification Settings State", err.Error())
		return
	}
	dynamic, err := tfprotov6.NewDynamicValue(schemaType, value)
	if err != nil {
		resp.Diagnostics.AddError("Unable to Upgrade Notification Settings State", err.Error())
		return
	}
	resp.DynamicValue = &dynamic
}

// backfillNotificationEventsAddedToggles returns the state JSON with every
// missing or null added toggle set to false inside notification_events. A state
// without notification_events is returned unchanged.
func backfillNotificationEventsAddedToggles(raw []byte) ([]byte, error) {
	var state map[string]any
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("failed to decode the prior state: %w", err)
	}
	events, ok := state["notification_events"].(map[string]any)
	if !ok {
		return raw, nil
	}
	for _, name := range notificationEventsAddedToggles {
		if value, present := events[name]; !present || value == nil {
			events[name] = false
		}
	}
	return json.Marshal(state)
}
