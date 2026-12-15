package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	stepsecurityapi "github.com/step-security/terraform-provider-stepsecurity/internal/stepsecurity-api"
)

// Ensure the implementation satisfies the expected interfaces.
var (
	_ resource.Resource                   = &githubPolicyStoreResource{}
	_ resource.ResourceWithConfigure      = &githubPolicyStoreResource{}
	_ resource.ResourceWithImportState    = &githubPolicyStoreResource{}
	_ resource.ResourceWithValidateConfig = &githubPolicyStoreResource{}
	_ resource.ResourceWithModifyPlan     = &githubPolicyStoreResource{}
)

// NewOrderResource is a helper function to simplify the provider implementation.
func NewGithubPolicyStoreResource() resource.Resource {
	return &githubPolicyStoreResource{}
}

// orderResource is the resource implementation.
type githubPolicyStoreResource struct {
	client stepsecurityapi.Client
}

// Metadata returns the resource type name.
func (r *githubPolicyStoreResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_github_policy_store"
}

// Schema defines the schema for the resource.
func (r *githubPolicyStoreResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:    true,
				Description: "ID of the policy store. This is combination of owner and policy name.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"owner": schema.StringAttribute{
				Required:    true,
				Description: "Github Organization(owner) name",
			},
			"policy_name": schema.StringAttribute{
				Required:    true,
				Description: "Name of the policy",
			},
			"egress_policy": schema.StringAttribute{
				Required:    true,
				Description: "Egress policy mode. Can be 'audit' or 'block'",
			},
			"allowed_endpoints": schema.ListAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default: listdefault.StaticValue(
					types.ListValueMust(
						types.StringType,
						[]attr.Value{
							types.StringValue("github.com:443"),
						},
					),
				),
				PlanModifiers: []planmodifier.List{
					suppressAllowedEndpointsDefaultWhenDeniedSetModifier{},
				},
				Description: "List of allowed endpoints. This specifies list of enpoints to allow when egress policy is set to 'block' mode",
			},
			"denied_endpoints": schema.SetAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default: setdefault.StaticValue(
					types.SetValueMust(
						types.StringType,
						[]attr.Value{},
					),
				),
				Description: "Set of denied endpoints (hostnames only, e.g. 'evil.example.com'). Unlike allowed_endpoints, a port is not required and has no effect if included. This specifies endpoints to deny when egress policy is set to 'block' mode. Cannot be set together with allowed_endpoints.",
			},
			"base_policies": schema.SetAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Validators: []validator.Set{
					setvalidator.SizeAtMost(maxBasePolicies),
					setvalidator.ValueStringsAre(
						stringvalidator.RegexMatches(regexp.MustCompile(`\S`), "must not be empty"),
					),
				},
				Description: "Names of other policies of the same owner whose endpoints are added to this policy. " +
					"At most 3. A base policy must be of the same list type as this policy (an allow list or a deny list), " +
					"so a policy that uses a deny-list base must set `denied_endpoints` itself: without it `allowed_endpoints` takes its default and the policy is an allow list. " +
					"Bases go one level deep: a base policy cannot have base policies itself, and a policy that is used as a base cannot be given any. " +
					"A policy that is used as a base cannot be deleted or switched between an allow list and a deny list. " +
					"Reference the base as `stepsecurity_github_policy_store.<name>.policy_name` rather than typing its name, " +
					"so that Terraform creates the base before the policies that use it and, on destroy, deletes it after them. " +
					"To remove a base policy, use two applies: first remove the references to it and apply, then remove the base policy and apply. " +
					"Removing both in one apply fails, because Terraform deletes the base first and the API refuses to delete a base that is in use. " +
					"Do not set `create_before_destroy` on this resource: a replace would then delete the policy it has just saved. " +
					"While this attribute is left out, Terraform does not read or change the policy's base policies, so ones set outside Terraform (for example in the console) are kept. " +
					"Once it is set, Terraform manages the whole set: setting it to `[]`, or removing the attribute again, removes every base policy from the policy. " +
					"An imported policy that has base policies is managed from the import on.",
			},
			"disable_telemetry": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "This disables telemetry collection.",
			},
			"disable_sudo": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "This disables sudo access for HardenRunner agent",
			},
			"disable_file_monitoring": schema.BoolAttribute{
				Optional:    true,
				Computed:    true,
				Default:     booldefault.StaticBool(false),
				Description: "This disables file monitoring",
			},
			"lockdown": schema.SingleNestedAttribute{
				Optional:    true,
				Description: "Lockdown configuration. When enabled, stops the job if a selected detection fires.",
				Attributes: map[string]schema.Attribute{
					"enabled": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Default:     booldefault.StaticBool(false),
						Description: "Enable lockdown mode.",
					},
					"privileged_container": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Default:     booldefault.StaticBool(false),
						Description: "Trigger lockdown on Privileged-Container detection.",
					},
					"runner_worker_memory_read": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Default:     booldefault.StaticBool(false),
						Description: "Trigger lockdown on Runner-Worker-Memory-Read detection.",
					},
					"reverse_shell": schema.BoolAttribute{
						Optional:    true,
						Computed:    true,
						Default:     booldefault.StaticBool(false),
						Description: "Trigger lockdown on Reverse-Shell detection.",
					},
				},
			},
			"secure_registry": policySecureRegistrySchema(),
		},
	}
}

// maxBasePolicies is the number of base policies the API accepts on one policy.
const maxBasePolicies = 3

// suppressAllowedEndpointsDefaultWhenDeniedSetModifier prevents allowed_endpoints
// from resolving to its ["github.com:443"] default when the user configured
// denied_endpoints instead. Without this, a config that only sets
// denied_endpoints would still plan allowed_endpoints as its default, and the
// API rejects any request where both are non-empty with "allowed_endpoints and
// denied_endpoints cannot both be present" - even though the user never set
// allowed_endpoints themselves. If the user explicitly configures
// allowed_endpoints, this modifier does nothing and ValidateConfig's conflict
// check applies as normal.
type suppressAllowedEndpointsDefaultWhenDeniedSetModifier struct{}

func (m suppressAllowedEndpointsDefaultWhenDeniedSetModifier) Description(_ context.Context) string {
	return "Avoids defaulting allowed_endpoints when denied_endpoints is configured."
}

func (m suppressAllowedEndpointsDefaultWhenDeniedSetModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (m suppressAllowedEndpointsDefaultWhenDeniedSetModifier) PlanModifyList(ctx context.Context, req planmodifier.ListRequest, resp *planmodifier.ListResponse) {
	if !req.ConfigValue.IsNull() {
		return
	}

	var deniedEndpoints types.Set
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("denied_endpoints"), &deniedEndpoints)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if deniedEndpoints.IsUnknown() {
		resp.PlanValue = types.ListUnknown(types.StringType)
		return
	}

	if !deniedEndpoints.IsNull() && len(deniedEndpoints.Elements()) > 0 {
		resp.PlanValue = types.ListValueMust(types.StringType, []attr.Value{})
	}
}

// Configure adds the provider configured client to the resource.
func (r *githubPolicyStoreResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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

// ValidateConfig implements resource.ResourceWithValidateConfig.
func (r *githubPolicyStoreResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var model githubPolicyStoreModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &model)...)
	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(validatePolicySecureRegistry(ctx, model.SecureRegistry)...)
	validateBasePolicyNames(model, resp)

	// Defer validation until both are fully known — avoids erroring on
	// partially-unknown config (e.g. values derived from other resources).
	if model.AllowedEndpoints.IsUnknown() || model.DeniedEndpoints.IsUnknown() {
		return
	}

	allowedLen := 0
	if !model.AllowedEndpoints.IsNull() {
		allowedLen = len(model.AllowedEndpoints.Elements())
	}
	deniedLen := 0
	if !model.DeniedEndpoints.IsNull() {
		deniedLen = len(model.DeniedEndpoints.Elements())
	}

	if allowedLen > 0 && deniedLen > 0 {
		resp.Diagnostics.AddAttributeError(
			path.Root("denied_endpoints"),
			"Conflicting endpoint lists",
			"`allowed_endpoints` and `denied_endpoints` cannot both be set. Use one or the other.",
		)
	}
}

// validateBasePolicyNames reports a null name and a policy that lists itself as a base. The other
// base policy rules need the owner's other policies and are checked by the API.
func validateBasePolicyNames(model githubPolicyStoreModel, resp *resource.ValidateConfigResponse) {
	if model.PolicyName.IsNull() || model.PolicyName.IsUnknown() || model.BasePolicies.IsNull() || model.BasePolicies.IsUnknown() {
		return
	}
	for _, element := range model.BasePolicies.Elements() {
		name, ok := element.(types.String)
		if ok && name.IsNull() {
			resp.Diagnostics.AddAttributeError(
				path.Root("base_policies"),
				"Invalid base policy",
				"base_policies cannot contain null.",
			)
			return
		}
		if !ok || name.IsUnknown() {
			continue
		}
		if name.ValueString() == model.PolicyName.ValueString() {
			resp.Diagnostics.AddAttributeError(
				path.Root("base_policies"),
				"Invalid base policy",
				fmt.Sprintf("Policy %q cannot name itself as a base.", name.ValueString()),
			)
			return
		}
	}
}

// storedBasePolicies is the set of base policies the API returned for policy: an empty
// set, never null, when it has none.
func storedBasePolicies(policy *stepsecurityapi.GitHubPolicyStorePolicy) types.Set {
	names := make([]attr.Value, 0, len(policy.BasePolicies))
	for _, name := range policy.BasePolicies {
		names = append(names, types.StringValue(name))
	}
	return types.SetValueMust(types.StringType, names)
}

// addBasePoliciesNotStoredError reports a save after which the API holds a different set
// of base policies than the one that was sent. planned is null when the save did not
// send base_policies, and then there is nothing to report. An API from before base
// policies ignores the field and answers the save with success. It returns whether it
// added the error.
func addBasePoliciesNotStoredError(planned, stored types.Set, diags *diag.Diagnostics, note string) bool {
	if planned.IsNull() || planned.IsUnknown() || planned.Equal(stored) {
		return false
	}
	diags.AddAttributeError(
		path.Root("base_policies"),
		"Base policies were not stored",
		fmt.Sprintf("The StepSecurity API did not store base_policies (planned: %s, stored: %s). "+
			"This StepSecurity backend may not support base policies yet.%s",
			basePolicyNamesText(planned), basePolicyNamesText(stored), note),
	)
	return true
}

// basePolicyNamesText renders a set of names as a sorted JSON-style list.
func basePolicyNamesText(set types.Set) string {
	names := []string{}
	for _, element := range set.Elements() {
		if name, ok := element.(types.String); ok {
			names = append(names, strconv.Quote(name.ValueString()))
		}
	}
	sort.Strings(names)
	return "[" + strings.Join(names, ", ") + "]"
}

// policyStoreErrorDetail is the diagnostic text for a failed policy store call. When the
// API refused the request (400 or 409, which is how it reports the base policy rules), the
// text is the API's own message; anything else keeps the full error.
func policyStoreErrorDetail(action string, err error) string {
	var apiErr *stepsecurityapi.APIError
	if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusBadRequest || apiErr.StatusCode == http.StatusConflict) {
		if message := apiErr.Message(); message != "" {
			detail := fmt.Sprintf("The StepSecurity API rejected the request (HTTP %d): %s", apiErr.StatusCode, message)
			if action == "deleting" && apiErr.StatusCode == http.StatusConflict {
				detail += ". Remove it from base_policies of the listed policies first, in a separate apply."
			}
			return detail
		}
	}
	return fmt.Sprintf("Error %s policy: %s", action, err)
}

type githubPolicyStoreModel struct {
	ID                    types.String `tfsdk:"id"`
	Owner                 types.String `tfsdk:"owner"`
	PolicyName            types.String `tfsdk:"policy_name"`
	EgressPolicy          types.String `tfsdk:"egress_policy"`
	AllowedEndpoints      types.List   `tfsdk:"allowed_endpoints"`
	DeniedEndpoints       types.Set    `tfsdk:"denied_endpoints"`
	BasePolicies          types.Set    `tfsdk:"base_policies"`
	DisableTelemetry      types.Bool   `tfsdk:"disable_telemetry"`
	DisableSudo           types.Bool   `tfsdk:"disable_sudo"`
	DisableFileMonitoring types.Bool   `tfsdk:"disable_file_monitoring"`
	Lockdown              types.Object `tfsdk:"lockdown"`
	SecureRegistry        types.Object `tfsdk:"secure_registry"`
}

type lockdownConfigModel struct {
	Enabled                types.Bool `tfsdk:"enabled"`
	PrivilegedContainer    types.Bool `tfsdk:"privileged_container"`
	RunnerWorkerMemoryRead types.Bool `tfsdk:"runner_worker_memory_read"`
	ReverseShell           types.Bool `tfsdk:"reverse_shell"`
}

// ModifyPlan warns when the configuration starts managing a secure_registry
// block on a policy that already has one, for example from the console. The
// plan shows the block as added because state had none, but applying it
// replaces the stored settings Terraform manages, so the warning lists those.
func (r *githubPolicyStoreResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if r.client == nil || req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var state, plan githubPolicyStoreModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || !state.SecureRegistry.IsNull() || plan.SecureRegistry.IsNull() || plan.SecureRegistry.IsUnknown() {
		return
	}

	// Best effort: a failed read only means there is nothing to warn about.
	policy, err := r.client.GetGitHubPolicyStorePolicy(ctx, state.Owner.ValueString(), state.PolicyName.ValueString())
	if err != nil || policy == nil || policy.SecureRegistry == nil {
		return
	}
	planned, diags := policySecureRegistryValuesFromModel(ctx, plan.SecureRegistry)
	if diags.HasError() {
		return
	}
	stored, _ := splitPolicySecureRegistryBlock(policy.SecureRegistry)
	if changes := secureRegistryReplacements(stored, planned); len(changes) > 0 {
		resp.Diagnostics.AddAttributeWarning(path.Root("secure_registry"),
			"Existing Secure Registry settings will be replaced",
			"This policy already has a secure_registry block saved outside Terraform. Applying this configuration "+
				"changes these settings, which the plan cannot show because Terraform had no block in state:\n  "+
				strings.Join(changes, "\n  ")+
				"\nSettings this provider does not manage are kept.")
	}
}

// ImportState implements resource.ResourceWithImportState.
func (r *githubPolicyStoreResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	// The import ID should be the owner name
	id := req.ID

	// Split the ID into owner and policy name
	splitted := strings.Split(id, ":::")
	if len(splitted) != 2 {
		resp.Diagnostics.AddError(
			"Invalid Import ID",
			fmt.Sprintf("Expected owner:::policy_name, got: %s", id),
		)
		return
	}

	// Set the owner/policy name in the state
	owner := splitted[0]
	policyName := splitted[1]
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("owner"), owner)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("policy_name"), policyName)...)

	// Read the rest of the state. An imported policy's secure_registry block
	// and base policies are managed from then on.
	readResp := &resource.ReadResponse{State: resp.State}
	r.read(ctx, resp.State, readResp, true)
	resp.Diagnostics.Append(readResp.Diagnostics...)
	resp.State = readResp.State
}

// Create creates the resource and sets the initial Terraform state.
func (r *githubPolicyStoreResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan githubPolicyStoreModel

	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	policy := r.getGitHubPolicyStorePolicy(ctx, plan)
	if !plan.SecureRegistry.IsNull() {
		// A policy of this name may exist already: keep the settings in its
		// block that Terraform does not manage. A new policy has none, so a
		// failed read only means there is nothing to keep.
		var stored map[string]any
		if existing, err := r.client.GetGitHubPolicyStorePolicy(ctx, plan.Owner.ValueString(), plan.PolicyName.ValueString()); err == nil && existing != nil {
			stored = existing.SecureRegistry
		}
		setPolicySecureRegistry(ctx, policy, plan.SecureRegistry, stored, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	if !r.save(ctx, policy, "Failed to create policy", "creating", &resp.Diagnostics) {
		return
	}

	// get the policy and update state
	policy, err := r.client.GetGitHubPolicyStorePolicy(ctx, plan.Owner.ValueString(), plan.PolicyName.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(
			"Failed to read policy after create",
			fmt.Sprintf("Error reading policy after create: %s", err),
		)
		return
	}

	// update the state. base_policies stays as planned: null when the config leaves it
	// out, and otherwise the set that was sent, which the check below compares with the
	// one the API holds.
	r.updateGitHubPolicyStorePolicyState(policy, &plan, !plan.SecureRegistry.IsNull())

	// Terraform marks a resource as tainted when its create returns an error together
	// with state, and would then delete and recreate the policy on the next apply. So when
	// the base policies were not stored, no state is written: the policy stays in the API
	// and the next apply saves it again (the save is an upsert) without deleting anything.
	if addBasePoliciesNotStoredError(plan.BasePolicies, storedBasePolicies(policy), &resp.Diagnostics,
		" The policy was saved without them and exists in StepSecurity, but it is not recorded in the Terraform state. "+
			"The next apply saves it again. If you remove this resource from the configuration instead, "+
			"delete the policy in StepSecurity yourself, because Terraform does not track it.") {
		return
	}

	// Set state to fully populated data
	diags := resp.State.Set(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
}

// Read refreshes the Terraform state with the latest data.
func (r *githubPolicyStoreResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.read(ctx, req.State, resp, false)
}

// read refreshes current into resp. The secure_registry block is refreshed
// only while Terraform manages it (it is in state) or on import, so a block
// saved outside Terraform never shows up as a change to remove. The same goes
// for base_policies.
func (r *githubPolicyStoreResource) read(ctx context.Context, current tfsdk.State, resp *resource.ReadResponse, importing bool) {
	var state githubPolicyStoreModel
	resp.Diagnostics.Append(current.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	policy, err := r.client.GetGitHubPolicyStorePolicy(ctx, state.Owner.ValueString(), state.PolicyName.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(
			"Failed to read policy",
			fmt.Sprintf("Error reading policy: %s", err),
		)
		return
	}

	// update the state
	manageSecureRegistry := importing || !state.SecureRegistry.IsNull()
	if unmanaged := r.updateGitHubPolicyStorePolicyState(policy, &state, manageSecureRegistry); len(unmanaged) > 0 {
		summary, detail := unmanagedSecureRegistryWarning(unmanaged)
		resp.Diagnostics.AddAttributeWarning(path.Root("secure_registry"), summary, detail)
	}
	// An import takes over the base policies only when the policy has some, so
	// importing a policy without them does not ask for base_policies = [] in config.
	if !state.BasePolicies.IsNull() || (importing && len(policy.BasePolicies) > 0) {
		state.BasePolicies = storedBasePolicies(policy)
	}
	// Set state to fully populated data
	diags := resp.State.Set(ctx, state)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

}

// Update updates the resource and sets the updated Terraform state on success.
func (r *githubPolicyStoreResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state githubPolicyStoreModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	policy := r.getGitHubPolicyStorePolicy(ctx, plan)
	switch {
	case !plan.SecureRegistry.IsNull():
		// Read the stored block so the settings Terraform does not manage
		// are kept.
		stored, err := r.client.GetGitHubPolicyStorePolicy(ctx, plan.Owner.ValueString(), plan.PolicyName.ValueString())
		if err != nil {
			resp.Diagnostics.AddError(
				"Failed to read policy before update",
				fmt.Sprintf("Error reading policy before update: %s", err),
			)
			return
		}
		setPolicySecureRegistry(ctx, policy, plan.SecureRegistry, stored.SecureRegistry, &resp.Diagnostics)
		if resp.Diagnostics.HasError() {
			return
		}
	case !state.SecureRegistry.IsNull():
		// Terraform managed the block and it was removed from config.
		policy.RemoveSecureRegistry = true
	}
	// sentBasePolicies is the set this save sends: the planned one, an empty one when
	// Terraform managed base_policies and it was removed from config, and null (nothing
	// is sent) when Terraform does not manage it.
	sentBasePolicies := plan.BasePolicies
	if plan.BasePolicies.IsNull() && !state.BasePolicies.IsNull() {
		sentBasePolicies = types.SetValueMust(types.StringType, []attr.Value{})
		policy.SetBasePolicies = true
	}
	if !r.save(ctx, policy, "Failed to update policy", "updating", &resp.Diagnostics) {
		return
	}

	// get the policy and update state
	saved, err := r.client.GetGitHubPolicyStorePolicy(ctx, plan.Owner.ValueString(), plan.PolicyName.ValueString())
	if err != nil {
		resp.Diagnostics.AddError(
			"Failed to read policy after update",
			fmt.Sprintf("Error reading policy after update: %s", err),
		)
		return
	}

	// When the API did not store the base policies that were sent, state keeps the value
	// it had, so the change stays pending instead of being recorded as done.
	stored := storedBasePolicies(saved)
	notStored := !sentBasePolicies.IsNull() && !sentBasePolicies.Equal(stored)
	if notStored {
		plan.BasePolicies = state.BasePolicies
	}

	// Set state to fully populated data
	diags := resp.State.Set(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	if notStored {
		addBasePoliciesNotStoredError(sentBasePolicies, stored, &resp.Diagnostics, "")
	}

}

// save saves the whole policy. A secure_registry block the API rejects is
// reported on that attribute, and the API's warnings about it are passed on.
func (r *githubPolicyStoreResource) save(ctx context.Context, policy *stepsecurityapi.GitHubPolicyStorePolicy, summary, action string, diags *diag.Diagnostics) bool {
	warnings, err := r.client.CreateGitHubPolicyStorePolicy(ctx, policy)
	if err != nil {
		if strings.Contains(err.Error(), "invalid secure_registry") {
			diags.AddAttributeError(path.Root("secure_registry"), "Invalid secure_registry", fmt.Sprintf("The API rejected the block: %s", err))
		} else {
			diags.AddError(summary, policyStoreErrorDetail(action, err))
		}
		return false
	}
	if len(warnings) > 0 {
		diags.AddAttributeWarning(path.Root("secure_registry"), "Secure Registry saved with warnings", strings.Join(warnings, "\n"))
	}
	return true
}

// setPolicySecureRegistry puts the planned block on policy, over the settings
// of the stored block that Terraform does not manage.
func setPolicySecureRegistry(ctx context.Context, policy *stepsecurityapi.GitHubPolicyStorePolicy, planned types.Object, stored map[string]any, diags *diag.Diagnostics) {
	values, d := policySecureRegistryValuesFromModel(ctx, planned)
	diags.Append(d...)
	if d.HasError() {
		return
	}
	_, rest := splitPolicySecureRegistryBlock(stored)
	if unmanaged := unmanagedSecureRegistryPaths(rest); len(unmanaged) > 0 {
		summary, detail := unmanagedSecureRegistryWarning(unmanaged)
		diags.AddAttributeWarning(path.Root("secure_registry"), summary, detail)
	}
	policy.SecureRegistry = buildPolicySecureRegistryBlock(values, rest)
}

// Delete deletes the resource and removes the Terraform state on success.
func (r *githubPolicyStoreResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state githubPolicyStoreModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	if err := r.client.DeleteGitHubPolicyStorePolicy(ctx, state.Owner.ValueString(), state.PolicyName.ValueString()); err != nil {
		resp.Diagnostics.AddError(
			"Failed to delete policy",
			policyStoreErrorDetail("deleting", err),
		)
		return
	}
}

// updateGitHubPolicyStorePolicyState copies policy into state. The
// secure_registry block is copied only when manageSecureRegistry is set; the
// settings in it that Terraform does not manage are returned as paths.
func (r *githubPolicyStoreResource) updateGitHubPolicyStorePolicyState(policy *stepsecurityapi.GitHubPolicyStorePolicy, state *githubPolicyStoreModel, manageSecureRegistry bool) []string {

	var allowedEndpoints []attr.Value
	for _, endpoint := range policy.AllowedEndpoints {
		allowedEndpoints = append(allowedEndpoints, types.StringValue(endpoint))
	}

	var deniedEndpoints []attr.Value
	for _, endpoint := range policy.DeniedEndpoints {
		deniedEndpoints = append(deniedEndpoints, types.StringValue(endpoint))
	}

	state.ID = types.StringValue(policy.Owner + ":::" + policy.PolicyName)
	state.Owner = types.StringValue(policy.Owner)
	state.PolicyName = types.StringValue(policy.PolicyName)
	state.AllowedEndpoints = types.ListValueMust(
		types.StringType,
		allowedEndpoints,
	)
	state.DeniedEndpoints = types.SetValueMust(
		types.StringType,
		deniedEndpoints,
	)
	// base_policies is left as it is: the callers copy it only while Terraform manages it.
	state.EgressPolicy = types.StringValue(policy.EgressPolicy)
	state.DisableTelemetry = types.BoolValue(policy.DisableTelemetry)
	state.DisableSudo = types.BoolValue(policy.DisableSudo)
	state.DisableFileMonitoring = types.BoolValue(policy.DisableFileMonitoring)

	lockdownAttrTypes := map[string]attr.Type{
		"enabled":                   types.BoolType,
		"privileged_container":      types.BoolType,
		"runner_worker_memory_read": types.BoolType,
		"reverse_shell":             types.BoolType,
	}
	if policy.Lockdown != nil {
		detectionSet := make(map[string]bool)
		for _, d := range policy.Lockdown.Detections {
			detectionSet[d] = true
		}
		lockdownObj, _ := types.ObjectValue(lockdownAttrTypes, map[string]attr.Value{
			"enabled":                   types.BoolValue(policy.Lockdown.Enabled),
			"privileged_container":      types.BoolValue(detectionSet["Privileged-Container"]),
			"runner_worker_memory_read": types.BoolValue(detectionSet["Runner-Worker-Memory-Read"]),
			"reverse_shell":             types.BoolValue(detectionSet["Reverse-Shell"]),
		})
		state.Lockdown = lockdownObj
	} else {
		state.Lockdown = types.ObjectNull(lockdownAttrTypes)
	}

	if !manageSecureRegistry {
		return nil
	}
	if policy.SecureRegistry == nil {
		state.SecureRegistry = types.ObjectNull(policySecureRegistryAttrTypes())
		return nil
	}
	values, rest := splitPolicySecureRegistryBlock(policy.SecureRegistry)
	state.SecureRegistry = values.toObject()
	return unmanagedSecureRegistryPaths(rest)
}

func (r *githubPolicyStoreResource) getGitHubPolicyStorePolicy(ctx context.Context, plan githubPolicyStoreModel) *stepsecurityapi.GitHubPolicyStorePolicy {
	var allowedEndpoints []string
	for _, ep := range plan.AllowedEndpoints.Elements() {
		allowedEndpoints = append(allowedEndpoints, ep.(types.String).ValueString())
	}

	var deniedEndpoints []string
	for _, ep := range plan.DeniedEndpoints.Elements() {
		deniedEndpoints = append(deniedEndpoints, ep.(types.String).ValueString())
	}

	// base_policies is sent only when the config sets it, so base policies set outside
	// Terraform are kept while it is left out. A set has no order, so the names are
	// sorted to send the same request on every apply.
	basePolicies := []string{}
	for _, name := range plan.BasePolicies.Elements() {
		basePolicies = append(basePolicies, name.(types.String).ValueString())
	}
	sort.Strings(basePolicies)

	var lockdownConfig *stepsecurityapi.LockdownConfig
	if !plan.Lockdown.IsNull() && !plan.Lockdown.IsUnknown() {
		var lm lockdownConfigModel
		plan.Lockdown.As(ctx, &lm, basetypes.ObjectAsOptions{})

		var detections []string
		if lm.PrivilegedContainer.ValueBool() {
			detections = append(detections, "Privileged-Container")
		}
		if lm.RunnerWorkerMemoryRead.ValueBool() {
			detections = append(detections, "Runner-Worker-Memory-Read")
		}
		if lm.ReverseShell.ValueBool() {
			detections = append(detections, "Reverse-Shell")
		}

		lockdownConfig = &stepsecurityapi.LockdownConfig{
			Enabled:    lm.Enabled.ValueBool(),
			Detections: detections,
		}
	}

	return &stepsecurityapi.GitHubPolicyStorePolicy{
		Owner:                 plan.Owner.ValueString(),
		PolicyName:            plan.PolicyName.ValueString(),
		AllowedEndpoints:      allowedEndpoints,
		DeniedEndpoints:       deniedEndpoints,
		EgressPolicy:          plan.EgressPolicy.ValueString(),
		DisableTelemetry:      plan.DisableTelemetry.ValueBool(),
		DisableSudo:           plan.DisableSudo.ValueBool(),
		DisableFileMonitoring: plan.DisableFileMonitoring.ValueBool(),
		Lockdown:              lockdownConfig,
		BasePolicies:          basePolicies,
		SetBasePolicies:       !plan.BasePolicies.IsNull(),
	}
}
