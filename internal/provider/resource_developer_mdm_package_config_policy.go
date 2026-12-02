package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/mapvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	stepsecurityapi "github.com/step-security/terraform-provider-stepsecurity/internal/stepsecurity-api"
)

// Ensure the implementation satisfies the expected interfaces.
var (
	_ resource.Resource                   = &developerMDMPackageConfigPolicyResource{}
	_ resource.ResourceWithConfigure      = &developerMDMPackageConfigPolicyResource{}
	_ resource.ResourceWithImportState    = &developerMDMPackageConfigPolicyResource{}
	_ resource.ResourceWithValidateConfig = &developerMDMPackageConfigPolicyResource{}
)

// Backend caps on npm settings, mirrored here so an oversized map fails at plan time.
const (
	developerMDMMaxNPMSettings          = 50
	developerMDMMaxNPMSettingKeyBytes   = 512
	developerMDMMaxNPMSettingValueBytes = 4096
)

// developerMDMPackageConfigClients lists the clients each package_config target configures.
// A target absent from it takes no clients at all.
var developerMDMPackageConfigClients = map[string][]string{
	stepsecurityapi.DeveloperMDMTargetPyPI: {stepsecurityapi.DeveloperMDMPyPIClientPip, stepsecurityapi.DeveloperMDMPyPIClientUv},
	stepsecurityapi.DeveloperMDMTargetJava: {stepsecurityapi.DeveloperMDMJavaClientMaven},
}

// NewDeveloperMDMPackageConfigPolicyResource is a helper function to simplify the provider implementation.
func NewDeveloperMDMPackageConfigPolicyResource() resource.Resource {
	return &developerMDMPackageConfigPolicyResource{}
}

// developerMDMPackageConfigPolicyResource is the resource implementation.
type developerMDMPackageConfigPolicyResource struct {
	client stepsecurityapi.Client
}

// developerMDMPackageConfigPolicyModel maps the resource schema data. Unlike the IDE
// extension policy, package_config carries no rules and no user-facing mode: the backend
// enforces a single meaningful mode (allowlist, "the allowed registry"), so it is not
// exposed here. settings and clients are framework collections rather than Go maps and
// slices so null, known empty, wholly unknown, and known-with-unknown-elements stay four
// distinguishable states through configuration and planning.
type developerMDMPackageConfigPolicyModel struct {
	ID           types.String `tfsdk:"id"`
	PolicyID     types.String `tfsdk:"policy_id"`
	Name         types.String `tfsdk:"name"`
	Description  types.String `tfsdk:"description"`
	Target       types.String `tfsdk:"target"`
	RegistryType types.String `tfsdk:"registry_type"`
	Settings     types.Map    `tfsdk:"settings"`
	Clients      types.Set    `tfsdk:"clients"`
	CreatedBy    types.String `tfsdk:"created_by"`
	CreatedAt    types.String `tfsdk:"created_at"`
	UpdatedBy    types.String `tfsdk:"updated_by"`
	UpdatedAt    types.String `tfsdk:"updated_at"`
}

// Metadata returns the resource type name.
func (r *developerMDMPackageConfigPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_developer_mdm_package_config_policy"
}

// Schema defines the schema for the resource.
func (r *developerMDMPackageConfigPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Manages a Developer MDM package manager configuration policy in StepSecurity. " +
			"The policy governs a managed device's package manager configuration (npm's user-level `.npmrc`, " +
			"pip/uv configuration for PyPI, the Go module proxy, or Maven's user-level `~/.m2/settings.xml` for " +
			"`java`); StepSecurity compiles and enforces it on " +
			"assigned devices. The StepSecurity registry URL and the tenant's registry auth key are injected by " +
			"StepSecurity at compile time and are never part of this resource. Whenever the policy selects the " +
			"StepSecurity registry -- which is the default, and is required today for `pypi`, `go`, and `java` -- creating " +
			"or updating it fails with a 409 while the tenant's StepSecurity secure registry is not onboarded. " +
			"A settings-only npm policy (`registry_type = \"none\"`) does not need the secure registry.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Resource identifier. Same value as `policy_id`.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"policy_id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The unique identifier for this policy generated by StepSecurity.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "The name of the policy.",
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"description": schema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Optional human-readable description.",
			},
			"target": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(stepsecurityapi.DeveloperMDMTargetNPM),
				MarkdownDescription: "Package ecosystem this policy governs: `npm` (default), `pypi`, `go`, or " +
					"`java`. `java` configures Maven, which is its only build tool, and requires Maven " +
					"registry access to be enabled for the tenant -- a secure registry key on its own is " +
					"not enough, and the API rejects the policy until that access is enabled. " +
					"The API rejects changing a policy's target in place, so a change here replaces the policy.",
				Validators: []validator.String{
					stringvalidator.OneOf(
						stepsecurityapi.DeveloperMDMTargetNPM,
						stepsecurityapi.DeveloperMDMTargetPyPI,
						stepsecurityapi.DeveloperMDMTargetGo,
						stepsecurityapi.DeveloperMDMTargetJava,
					),
				},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"registry_type": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(stepsecurityapi.DeveloperMDMRegistryTypeStepSecurity),
				MarkdownDescription: "Which registry the managed package config points at. Defaults to " +
					"`stepsecurity` (the tenant's StepSecurity secure registry) for every target, including when " +
					"npm `settings` are present -- adding settings to an existing policy keeps the StepSecurity " +
					"registry and produces a combined configuration. The only other value is `none`, which is npm " +
					"only and selects a settings-only policy: no provider-managed StepSecurity registry, so " +
					"`settings` must carry its own `registry` or `@scope:registry` entry. `none` is a provider-side " +
					"selector and is never sent to the API. `pypi`, `go`, and `java` require `stepsecurity` today.",
				Validators: []validator.String{
					stringvalidator.OneOf(
						stepsecurityapi.DeveloperMDMRegistryTypeStepSecurity,
						stepsecurityapi.DeveloperMDMRegistryTypeNone,
					),
				},
			},
			"settings": schema.MapAttribute{
				Optional:    true,
				ElementType: types.StringType,
				MarkdownDescription: "npm only. Additional `.npmrc` keys written to the managed device. The API currently accepts " +
					"`save-exact`, `engine-strict` and `fund` (each `true` or `false`), `registry` (only with " +
					"`registry_type = \"none\"`), a third-party `@scope:registry`, and a URL-scoped " +
					"`//host/path/:_authToken`, and rejects any other key. Values are always strings, including " +
					"numeric- and boolean-looking ones. Registry URLs must already be in the API's canonical form " +
					"(https, no embedded credentials, no query or fragment, lowercase host, a percent-encoded " +
					"path, exactly one trailing slash) and keys and values must have no leading or trailing " +
					"spaces or tabs, because the API " +
					"rewrites non-canonical input and Terraform would then report an inconsistent result after " +
					"apply. Authenticate with an environment reference such as `$${EXAMPLE_NPM_TOKEN}`, which is " +
					"written literally into `.npmrc` for the device to resolve; never place a real credential here. " +
					"Omit the attribute to remove all settings; an empty map is rejected.",
				Validators: []validator.Map{
					mapvalidator.SizeAtLeast(1),
					mapvalidator.SizeAtMost(developerMDMMaxNPMSettings),
					mapvalidator.KeysAre(
						stringvalidator.LengthAtLeast(1),
						stringvalidator.LengthAtMost(developerMDMMaxNPMSettingKeyBytes),
					),
					mapvalidator.ValueStringsAre(
						stringvalidator.LengthAtMost(developerMDMMaxNPMSettingValueBytes),
					),
				},
			},
			"clients": schema.SetAttribute{
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				MarkdownDescription: "Which package clients the policy configures. `pypi` takes `pip` and `uv` and " +
					"requires at least one. `java` takes only `maven`, and defaults to `[\"maven\"]` when omitted, " +
					"because Maven is the one build tool a Java policy configures and the API stores that singleton " +
					"either way. `npm` and `go` take no clients. Order is irrelevant.",
				Validators: []validator.Set{
					setvalidator.SizeAtLeast(1),
					setvalidator.ValueStringsAre(
						stringvalidator.OneOf(
							stepsecurityapi.DeveloperMDMPyPIClientPip,
							stepsecurityapi.DeveloperMDMPyPIClientUv,
							stepsecurityapi.DeveloperMDMJavaClientMaven,
						),
					),
				},
				PlanModifiers: []planmodifier.Set{
					developerMDMPackageConfigClientsDefault{},
				},
			},
			"created_by": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The user who created this policy.",
			},
			"created_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The timestamp when this policy was created.",
			},
			"updated_by": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The user who last updated this policy.",
			},
			"updated_at": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The timestamp when this policy was last updated.",
			},
		},
	}
}

// developerMDMPackageConfigClientsDefault resolves `clients` for a configuration that omits
// it, against the target the plan resolved. Java always configures Maven, so the API stores
// and returns ["maven"] whether or not the request carried it: planning null there would make
// the apply result inconsistent with the plan. Every other target keeps null, which is what
// the request builder reads as "this target has no clients".
type developerMDMPackageConfigClientsDefault struct{}

func (m developerMDMPackageConfigClientsDefault) Description(_ context.Context) string {
	return "Defaults clients to [\"maven\"] for a java policy that omits it, and to null for every other target."
}

func (m developerMDMPackageConfigClientsDefault) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (m developerMDMPackageConfigClientsDefault) PlanModifySet(ctx context.Context, req planmodifier.SetRequest, resp *planmodifier.SetResponse) {
	// A configured value -- known, unknown, or deliberately invalid -- is never replaced.
	if !req.ConfigValue.IsNull() {
		return
	}

	var target types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("target"), &target)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// An unknown target cannot choose a default. Leaving the value unknown makes Terraform
	// plan again at apply, when the resolved target decides -- writing null or ["maven"]
	// here would be a guess.
	if target.IsUnknown() {
		resp.PlanValue = types.SetUnknown(types.StringType)
		return
	}

	if developerMDMPackageConfigTarget(target) != stepsecurityapi.DeveloperMDMTargetJava {
		resp.PlanValue = types.SetNull(types.StringType)
		return
	}

	resp.PlanValue = stringSetValueOrNull(developerMDMPackageConfigClients[stepsecurityapi.DeveloperMDMTargetJava], &resp.Diagnostics)
}

// Configure adds the provider configured client to the resource.
func (r *developerMDMPackageConfigPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}

	client, ok := req.ProviderData.(stepsecurityapi.Client)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			fmt.Sprintf("Expected stepsecurityapi.Client, got: %T. Please report this issue to the provider developers.", req.ProviderData),
		)
		return
	}

	r.client = client
}

// ValidateConfig runs the target-specific combination checks that schema validators cannot express.
func (r *developerMDMPackageConfigPolicyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var model developerMDMPackageConfigPolicyModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &model)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(validateDeveloperMDMPackageConfigPolicy(ctx, model)...)
}

// Create creates the resource and sets the initial Terraform state.
func (r *developerMDMPackageConfigPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan developerMDMPackageConfigPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// Re-validate against the resolved plan: combinations deferred during configuration
	// validation because an input was unknown are checkable now.
	resp.Diagnostics.Append(validateDeveloperMDMPackageConfigPolicy(ctx, plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	apiReq := buildDeveloperMDMPackageConfigPolicyRequest(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	created, err := r.client.CreateDeveloperMDMPolicy(ctx, apiReq)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error creating Developer MDM package config policy",
			"Could not create policy, unexpected error: "+err.Error()+
				developerMDMPackageConfigSecureRegistryHint(plan),
		)
		return
	}

	applyDeveloperMDMPackageConfigPolicyToModel(ctx, created, &plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

// Read refreshes the Terraform state with the latest data.
func (r *developerMDMPackageConfigPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state developerMDMPackageConfigPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	policy, err := r.client.GetDeveloperMDMPolicy(ctx, state.PolicyID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(
			"Error reading Developer MDM package config policy",
			"Could not read policy ID "+state.PolicyID.ValueString()+": "+err.Error(),
		)
		return
	}

	applyDeveloperMDMPackageConfigPolicyToModel(ctx, policy, &state, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

// Update updates the resource and sets the updated Terraform state on success.
func (r *developerMDMPackageConfigPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan developerMDMPackageConfigPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(validateDeveloperMDMPackageConfigPolicy(ctx, plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	apiReq := buildDeveloperMDMPackageConfigPolicyRequest(ctx, plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	updated, err := r.client.UpdateDeveloperMDMPolicy(ctx, plan.PolicyID.ValueString(), apiReq)
	if err != nil {
		resp.Diagnostics.AddError(
			"Error updating Developer MDM package config policy",
			"Could not update policy, unexpected error: "+err.Error()+
				developerMDMPackageConfigSecureRegistryHint(plan),
		)
		return
	}

	applyDeveloperMDMPackageConfigPolicyToModel(ctx, updated, &plan, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

// Delete deletes the resource and removes the Terraform state on success.
func (r *developerMDMPackageConfigPolicyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state developerMDMPackageConfigPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.DeleteDeveloperMDMPolicy(ctx, state.PolicyID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(
			"Error deleting Developer MDM package config policy",
			"Could not delete policy, unexpected error: "+err.Error(),
		)
		return
	}
}

// ImportState imports the resource by backend policy_id and lets Read populate the rest.
func (r *developerMDMPackageConfigPolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("policy_id"), req, resp)
}

// developerMDMPackageConfigSecureRegistryHint explains a 409 only for policies that actually
// ask for the tenant's StepSecurity secure registry. The hint is appended to every failure
// rather than matched on a status, so it has to stay silent wherever the guess would be
// wrong: a settings-only npm policy never hits the secure-registry gate, and java has more
// than one cause for a 409 -- the tenant's registry key, or Maven access not being enabled --
// plus a 500 when the eligibility lookup itself fails. The error already carries the API's
// own reason, so naming onboarding there would point the admin at the wrong action.
func developerMDMPackageConfigSecureRegistryHint(model developerMDMPackageConfigPolicyModel) string {
	if developerMDMPackageConfigRegistrySelector(model.RegistryType) == stepsecurityapi.DeveloperMDMRegistryTypeNone ||
		developerMDMPackageConfigTarget(model.Target) == stepsecurityapi.DeveloperMDMTargetJava {
		return ""
	}
	return "\n\nThis policy selects the StepSecurity secure registry. A 409 here means the tenant's " +
		"StepSecurity secure registry is not onboarded. Onboard it in the StepSecurity console before " +
		"managing this policy."
}

// buildDeveloperMDMPackageConfigPolicyRequest converts the model into an API request body.
// It hardcodes the category, spec version, and mode: package_config supports only spec
// version 1 and only mode allowlist, so the request always carries those values. Only the
// spec fields owned by the resolved target are serialized; the backend decodes each target's
// spec with DisallowUnknownFields.
func buildDeveloperMDMPackageConfigPolicyRequest(ctx context.Context, model developerMDMPackageConfigPolicyModel, diags *diag.Diagnostics) stepsecurityapi.DeveloperMDMPolicyRequest {
	// Terraform resolves configuration before create or update, so this is a guard rather
	// than a reachable path today. It exists so a future lifecycle change surfaces as an
	// explicit error instead of silently shipping a spec built from unresolved values --
	// which would read an unknown selector as StepSecurity or an unknown map as "no settings".
	if unresolved := developerMDMPackageConfigUnresolved(model); len(unresolved) > 0 {
		for _, p := range unresolved {
			diags.AddAttributeError(
				p,
				"Value is not fully known",
				fmt.Sprintf("`%s` must be fully known before the package config policy can be created or updated.", p),
			)
		}
		return stepsecurityapi.DeveloperMDMPolicyRequest{}
	}

	target := developerMDMPackageConfigTarget(model.Target)
	spec := stepsecurityapi.DeveloperMDMPackageConfigSpec{}
	if selector := developerMDMPackageConfigRegistrySelector(model.RegistryType); selector != stepsecurityapi.DeveloperMDMRegistryTypeNone {
		spec.Registry = &stepsecurityapi.DeveloperMDMRegistryRef{Type: selector}
	}
	switch {
	case target == stepsecurityapi.DeveloperMDMTargetNPM:
		spec.Settings = developerMDMPackageConfigSettings(ctx, model.Settings, diags)
	case developerMDMPackageConfigClients[target] != nil:
		// For java the plan modifier has already resolved the canonical singleton, so the
		// request carries it explicitly rather than relying on the API's own default.
		spec.Clients = sortedStringSet(ctx, model.Clients, diags)
	}
	if diags.HasError() {
		return stepsecurityapi.DeveloperMDMPolicyRequest{}
	}

	specJSON, err := json.Marshal(spec)
	if err != nil {
		diags.AddError("Failed to encode policy spec", err.Error())
	}

	return stepsecurityapi.DeveloperMDMPolicyRequest{
		Name:        model.Name.ValueString(),
		Description: model.Description.ValueString(),
		Category:    stepsecurityapi.DeveloperMDMCategoryPackageConfig,
		Target:      target,
		SpecVersion: stepsecurityapi.DeveloperMDMSpecVersionPackageConfig,
		Mode:        stepsecurityapi.DeveloperMDMModeAllowlist,
		Spec:        specJSON,
	}
}

// developerMDMPackageConfigUnresolved lists the authoring attributes the request needs that
// Terraform has not resolved yet, including unknown elements inside an otherwise known
// collection. Paths are sorted so the diagnostics do not depend on map iteration order.
func developerMDMPackageConfigUnresolved(model developerMDMPackageConfigPolicyModel) []path.Path {
	var unresolved []path.Path
	if model.Target.IsUnknown() {
		unresolved = append(unresolved, path.Root("target"))
	}
	if model.RegistryType.IsUnknown() {
		unresolved = append(unresolved, path.Root("registry_type"))
	}
	if model.Settings.IsUnknown() {
		unresolved = append(unresolved, path.Root("settings"))
	} else {
		for key, value := range model.Settings.Elements() {
			if value.IsUnknown() {
				unresolved = append(unresolved, path.Root("settings").AtMapKey(key))
			}
		}
	}
	if model.Clients.IsUnknown() {
		unresolved = append(unresolved, path.Root("clients"))
	} else {
		for _, value := range model.Clients.Elements() {
			if value.IsUnknown() {
				unresolved = append(unresolved, path.Root("clients"))
				break
			}
		}
	}
	sort.Slice(unresolved, func(i, j int) bool { return unresolved[i].String() < unresolved[j].String() })
	return unresolved
}

// developerMDMPackageConfigTarget defaults an omitted target to npm.
func developerMDMPackageConfigTarget(target types.String) string {
	if target.IsNull() || target.IsUnknown() || target.ValueString() == "" {
		return stepsecurityapi.DeveloperMDMTargetNPM
	}
	return target.ValueString()
}

// developerMDMPackageConfigRegistrySelector defaults an omitted registry selector to
// stepsecurity. The default is unconditional: adding npm settings does not silently opt an
// existing policy out of the StepSecurity registry -- that requires an explicit "none".
func developerMDMPackageConfigRegistrySelector(registryType types.String) string {
	if registryType.IsNull() || registryType.IsUnknown() || registryType.ValueString() == "" {
		return stepsecurityapi.DeveloperMDMRegistryTypeStepSecurity
	}
	return registryType.ValueString()
}

// developerMDMPackageConfigSettings converts a known settings map into the API representation.
func developerMDMPackageConfigSettings(ctx context.Context, settings types.Map, diags *diag.Diagnostics) map[string]string {
	if settings.IsNull() || settings.IsUnknown() {
		return nil
	}
	var values map[string]string
	diags.Append(settings.ElementsAs(ctx, &values, false)...)
	return values
}

// applyDeveloperMDMPackageConfigPolicyToModel applies an API policy response into the
// Terraform model. It rejects policies whose category or target this resource cannot
// represent rather than managing them with a lossy state.
func applyDeveloperMDMPackageConfigPolicyToModel(ctx context.Context, policy *stepsecurityapi.DeveloperMDMPolicy, model *developerMDMPackageConfigPolicyModel, diags *diag.Diagnostics) {
	if policy.Category != stepsecurityapi.DeveloperMDMCategoryPackageConfig {
		diags.AddError(
			"Unsupported Developer MDM policy category",
			fmt.Sprintf(
				"Policy %q has category %q, but stepsecurity_developer_mdm_package_config_policy only manages %q policies.",
				policy.PolicyID, policy.Category, stepsecurityapi.DeveloperMDMCategoryPackageConfig,
			),
		)
		return
	}

	// Policies created before the target field existed carry an empty target and are npm.
	target := policy.Target
	if target == "" {
		target = stepsecurityapi.DeveloperMDMTargetNPM
	}
	switch target {
	case stepsecurityapi.DeveloperMDMTargetNPM, stepsecurityapi.DeveloperMDMTargetPyPI,
		stepsecurityapi.DeveloperMDMTargetGo, stepsecurityapi.DeveloperMDMTargetJava:
	default:
		diags.AddError(
			"Unsupported Developer MDM policy target",
			fmt.Sprintf(
				"Policy %q has target %q, which stepsecurity_developer_mdm_package_config_policy cannot represent.",
				policy.PolicyID, policy.Target,
			),
		)
		return
	}

	var spec stepsecurityapi.DeveloperMDMPackageConfigSpec
	if len(policy.Spec) > 0 {
		if err := json.Unmarshal(policy.Spec, &spec); err != nil {
			diags.AddError("Failed to decode policy spec", err.Error())
			return
		}
	}
	specEmpty := spec.Registry == nil && len(spec.Settings) == 0 && len(spec.Clients) == 0

	// A returned registry wins. Otherwise the policy genuinely has no registry, which is the
	// settings-only "none" selector -- never invent a StepSecurity registry. The one
	// exception is the legacy npm case the resource already supported: a policy stored
	// before the spec existed at all, which the backend still compiles as StepSecurity.
	registrySelector := stepsecurityapi.DeveloperMDMRegistryTypeNone
	switch {
	case spec.Registry != nil && spec.Registry.Type != "":
		registrySelector = spec.Registry.Type
	case specEmpty && target == stepsecurityapi.DeveloperMDMTargetNPM:
		registrySelector = stepsecurityapi.DeveloperMDMRegistryTypeStepSecurity
	}

	settings := types.MapNull(types.StringType)
	if len(spec.Settings) > 0 {
		value, settingDiags := types.MapValueFrom(ctx, types.StringType, spec.Settings)
		diags.Append(settingDiags...)
		if diags.HasError() {
			return
		}
		settings = value
	}

	clients := types.SetNull(types.StringType)
	if len(spec.Clients) > 0 {
		value, clientDiags := types.SetValueFrom(ctx, types.StringType, spec.Clients)
		diags.Append(clientDiags...)
		if diags.HasError() {
			return
		}
		clients = value
	}

	model.ID = types.StringValue(policy.PolicyID)
	model.PolicyID = types.StringValue(policy.PolicyID)
	model.Name = types.StringValue(policy.Name)
	model.Target = types.StringValue(target)
	model.RegistryType = types.StringValue(registrySelector)
	model.Settings = settings
	model.Clients = clients
	model.CreatedBy = types.StringValue(policy.CreatedBy)
	model.CreatedAt = types.StringValue(policy.CreatedAt)
	model.UpdatedBy = types.StringValue(policy.UpdatedBy)
	model.UpdatedAt = types.StringValue(policy.UpdatedAt)

	if policy.Description != "" {
		model.Description = types.StringValue(policy.Description)
	} else {
		model.Description = types.StringNull()
	}
}

// validateDeveloperMDMPackageConfigPolicy checks the target-specific field combinations and
// the canonical-form rules the API would otherwise rewrite behind Terraform's back. The full
// npm parser, the tenant-specific collisions, and the rendered-size budget stay authoritative
// in the API: they depend on tenant state a local mirror could only get wrong.
//
// Checks whose own inputs are unknown are deferred and re-run from Create and Update; known
// invalid siblings are still reported. Unknown is never read as omitted, empty, or
// StepSecurity.
func validateDeveloperMDMPackageConfigPolicy(_ context.Context, model developerMDMPackageConfigPolicyModel) diag.Diagnostics {
	var diags diag.Diagnostics

	targetKnown := !model.Target.IsUnknown()
	target := developerMDMPackageConfigTarget(model.Target)
	selectorKnown := !model.RegistryType.IsUnknown()
	selector := developerMDMPackageConfigRegistrySelector(model.RegistryType)

	settingsKnown := !model.Settings.IsUnknown()
	clientsKnown := !model.Clients.IsUnknown()
	hasSettings := settingsKnown && !model.Settings.IsNull()
	hasClients := clientsKnown && !model.Clients.IsNull()

	if targetKnown {
		if hasSettings && target != stepsecurityapi.DeveloperMDMTargetNPM {
			diags.AddAttributeError(
				path.Root("settings"),
				"Settings are npm only",
				fmt.Sprintf("`settings` cannot be set when `target` is %q. Remove it or set `target = \"npm\"`.", target),
			)
		}
		allowedClients := developerMDMPackageConfigClients[target]
		switch {
		case !hasClients:
		case allowedClients == nil:
			diags.AddAttributeError(
				path.Root("clients"),
				"Clients are not supported for this target",
				fmt.Sprintf("`clients` cannot be set when `target` is %q. Remove it, or set `target` to %q or %q.",
					target, stepsecurityapi.DeveloperMDMTargetPyPI, stepsecurityapi.DeveloperMDMTargetJava),
			)
		default:
			for _, element := range model.Clients.Elements() {
				value, ok := element.(types.String)
				// Null and unknown elements are owned by the null check below and by the
				// deferral rule; the schema validator owns values outside the union.
				if !ok || value.IsNull() || value.IsUnknown() || slices.Contains(allowedClients, value.ValueString()) {
					continue
				}
				diags.AddAttributeError(
					path.Root("clients").AtSetValue(value),
					"Client is not valid for this target",
					fmt.Sprintf("`clients` contains %q, which a %q package config policy does not configure. Valid members are %q.",
						value.ValueString(), target, allowedClients),
				)
			}
		}
		if target == stepsecurityapi.DeveloperMDMTargetPyPI && clientsKnown && model.Clients.IsNull() {
			diags.AddAttributeError(
				path.Root("clients"),
				"Clients are required for PyPI",
				"A `pypi` package config policy must list at least one of `pip` or `uv` in `clients`.",
			)
		}
		if selectorKnown && selector == stepsecurityapi.DeveloperMDMRegistryTypeNone && target != stepsecurityapi.DeveloperMDMTargetNPM {
			diags.AddAttributeError(
				path.Root("registry_type"),
				"Registry type \"none\" is npm only",
				fmt.Sprintf("The API requires the StepSecurity registry for %q policies. Remove `registry_type` or set it to %q.",
					target, stepsecurityapi.DeveloperMDMRegistryTypeStepSecurity),
			)
		}
	}

	for _, value := range model.Clients.Elements() {
		if value.IsNull() {
			diags.AddAttributeError(
				path.Root("clients"),
				"Null client",
				"`clients` must not contain a null element.",
			)
			break
		}
	}

	// The settings rules below are npm rules. On another target the fields are already
	// reported as misplaced, so re-reporting their contents would only add noise.
	if targetKnown && target != stepsecurityapi.DeveloperMDMTargetNPM {
		return diags
	}

	// Everything below reads the settings map itself, so it waits until the map is known.
	if !settingsKnown {
		return diags
	}

	hasRegistrySetting := false
	hasScopedRegistrySetting := false
	for key, element := range model.Settings.Elements() {
		keyPath := path.Root("settings").AtMapKey(key)
		if element.IsNull() {
			diags.AddAttributeError(keyPath, "Null setting value", "A setting value must not be null. Use an empty string instead.")
			continue
		}
		if strings.Trim(key, " \t") != key {
			diags.AddAttributeError(
				keyPath,
				"Setting key is not in canonical form",
				"The API trims leading and trailing spaces and tabs from setting keys. Remove them so the stored policy matches the configuration.",
			)
		}
		bareRegistry := key == developerMDMNPMRegistrySettingKey
		scopedRegistry := strings.HasPrefix(key, "@") && strings.HasSuffix(key, ":"+developerMDMNPMRegistrySettingKey)
		hasRegistrySetting = hasRegistrySetting || bareRegistry
		hasScopedRegistrySetting = hasScopedRegistrySetting || scopedRegistry

		// The value can be unknown while the key is not; only the value-dependent checks defer.
		if element.IsUnknown() {
			continue
		}
		value, ok := element.(types.String)
		if !ok {
			continue
		}
		raw := value.ValueString()
		// Report the key, never the value: a setting value can hold a credential reference.
		if strings.Trim(raw, " \t") != raw {
			diags.AddAttributeError(
				keyPath,
				"Setting value is not in canonical form",
				"The API trims leading and trailing spaces and tabs from setting values. Remove them so the stored policy matches the configuration.",
			)
			continue
		}
		if bareRegistry || scopedRegistry {
			if summary, detail := validateNPMRegistryURL(raw); summary != "" {
				diags.AddAttributeError(keyPath, summary, detail)
			}
		}
	}

	if !selectorKnown {
		return diags
	}

	switch selector {
	case stepsecurityapi.DeveloperMDMRegistryTypeNone:
		if !hasSettings || (!hasRegistrySetting && !hasScopedRegistrySetting) {
			diags.AddAttributeError(
				path.Root("registry_type"),
				"Settings-only policy needs a registry setting",
				"`registry_type = \"none\"` selects a settings-only npm policy, so `settings` must define its own "+
					"`registry` or `@scope:registry` entry. Remove `registry_type` to keep the StepSecurity registry.",
			)
		}
	default:
		if hasRegistrySetting {
			diags.AddAttributeError(
				path.Root("settings").AtMapKey(developerMDMNPMRegistrySettingKey),
				"Default registry conflicts with the StepSecurity registry",
				fmt.Sprintf("A bare `registry` setting overrides the %q registry this policy selects. Move it to a scoped "+
					"`@scope:registry` entry, or set `registry_type = \"none\"` for a settings-only policy.", selector),
			)
		}
	}

	return diags
}

// developerMDMNPMRegistrySettingKey is the .npmrc key that sets the default registry. It is
// reserved while the policy also carries a StepSecurity registry, and required (bare or
// scoped) for a settings-only policy.
const developerMDMNPMRegistrySettingKey = "registry"

// validateNPMRegistryURL reports why a registry settings value is not in the canonical form
// the API stores. The API canonicalizes registry URLs, so accepting a non-canonical one here
// would come back changed and surface as "Provider produced inconsistent result after apply"
// rather than as a useful diagnostic.
func validateNPMRegistryURL(raw string) (summary, detail string) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "Invalid registry URL", "The value must be an absolute https URL."
	}
	if parsed.User != nil {
		return "Registry URL must not embed credentials",
			"Remove the user information from the URL. Authenticate with a separate `//host/path/:_authToken` entry " +
				"that references an environment variable."
	}
	if parsed.Scheme != "https" {
		return "Registry URL must use https", "The value must start with `https://`."
	}
	if parsed.Host == "" {
		return "Registry URL must include a host", "The value must be an absolute https URL."
	}
	if strings.ContainsAny(raw, "?#") {
		return "Registry URL must not contain a query or fragment", "Remove everything from the first `?` or `#`."
	}
	// EscapedPath, not Path: the API canonicalizes the escaped form, so `/my feed/` is
	// rewritten to `/my%20feed/` server-side and must be rejected here instead.
	canonical := parsed.Scheme + "://" + strings.ToLower(parsed.Host) + strings.TrimRight(parsed.EscapedPath(), "/") + "/"
	if canonical != raw {
		return "Registry URL is not in canonical form",
			"The API rewrites this URL, which would make the plan inconsistent after apply. Configure it as " +
				"`https://`, a lowercase host, a percent-encoded path with exactly one trailing slash, and nothing else."
	}
	return "", ""
}
