package provider

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	stepsecurityapi "github.com/step-security/terraform-provider-stepsecurity/internal/stepsecurity-api"
)

func basePolicySet(values ...string) types.Set {
	elements := make([]attr.Value, len(values))
	for i, v := range values {
		elements[i] = types.StringValue(v)
	}
	return types.SetValueMust(types.StringType, elements)
}

func policyStoreSchema(t *testing.T) schema.Schema {
	t.Helper()
	resp := &resource.SchemaResponse{}
	(&githubPolicyStoreResource{}).Schema(context.Background(), resource.SchemaRequest{}, resp)
	require.False(t, resp.Diagnostics.HasError(), "schema diagnostics: %v", resp.Diagnostics)
	return resp.Schema
}

func policyStoreModelWithBases(policyName types.String, basePolicies types.Set) githubPolicyStoreModel {
	return githubPolicyStoreModel{
		ID:                    types.StringValue("test-org:::app"),
		Owner:                 types.StringValue("test-org"),
		PolicyName:            policyName,
		EgressPolicy:          types.StringValue("block"),
		AllowedEndpoints:      types.ListValueMust(types.StringType, []attr.Value{types.StringValue("github.com:443")}),
		DeniedEndpoints:       types.SetValueMust(types.StringType, []attr.Value{}),
		BasePolicies:          basePolicies,
		DisableTelemetry:      types.BoolValue(false),
		DisableSudo:           types.BoolValue(false),
		DisableFileMonitoring: types.BoolValue(false),
		Lockdown: types.ObjectNull(map[string]attr.Type{
			"enabled":                   types.BoolType,
			"privileged_container":      types.BoolType,
			"runner_worker_memory_read": types.BoolType,
			"reverse_shell":             types.BoolType,
		}),
		SecureRegistry: types.ObjectNull(policySecureRegistryAttrTypes()),
	}
}

func diagnosticsText(diags diag.Diagnostics) string {
	var b strings.Builder
	for _, d := range diags {
		fmt.Fprintf(&b, "%s: %s\n", d.Summary(), d.Detail())
	}
	return b.String()
}

func TestGithubPolicyStoreResource_BasePoliciesSchema(t *testing.T) {
	t.Parallel()

	attribute, ok := policyStoreSchema(t).Attributes["base_policies"]
	require.True(t, ok, "base_policies attribute not found in schema")

	setAttribute, ok := attribute.(schema.SetAttribute)
	require.True(t, ok, "base_policies should be a set, got %T", attribute)
	assert.Equal(t, types.StringType, setAttribute.ElementType)
	assert.True(t, setAttribute.IsOptional())
	// Not computed and no default: left out of the config it stays null, which is how the
	// resource tells "Terraform does not manage the base policies" from "there are none".
	assert.False(t, setAttribute.IsComputed())
	assert.Nil(t, setAttribute.Default)
}

// A set in the config is sent, [] included, because the API clears base policies only
// for []. A config without the attribute sends nothing, so the API keeps what it has.
func TestGithubPolicyStoreResource_BasePoliciesToAPI(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		basePolicies types.Set
		expected     []string
		expectedSet  bool
	}{
		{name: "sorted_names", basePolicies: basePolicySet("base-b", "base-a"), expected: []string{"base-a", "base-b"}, expectedSet: true},
		{name: "empty_set", basePolicies: basePolicySet(), expected: []string{}, expectedSet: true},
		{name: "null_set", basePolicies: types.SetNull(types.StringType), expected: []string{}, expectedSet: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := &githubPolicyStoreResource{}
			policy := r.getGitHubPolicyStorePolicy(context.Background(), policyStoreModelWithBases(types.StringValue("app"), tc.basePolicies))

			assert.Equal(t, tc.expected, policy.BasePolicies)
			assert.Equal(t, tc.expectedSet, policy.SetBasePolicies)
		})
	}
}

// A response without base_policies means the policy has none: an empty set, never null,
// so a managed policy without bases matches base_policies = [] in the config.
func TestGithubPolicyStoreResource_StoredBasePolicies(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		basePolicies []string
		expected     types.Set
	}{
		{name: "with_bases", basePolicies: []string{"base-a", "base-b"}, expected: basePolicySet("base-a", "base-b")},
		{name: "field_absent", basePolicies: nil, expected: basePolicySet()},
		{name: "empty", basePolicies: []string{}, expected: basePolicySet()},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			policy := &stepsecurityapi.GitHubPolicyStorePolicy{
				Owner:        "test-org",
				PolicyName:   "app",
				EgressPolicy: "block",
				BasePolicies: tc.basePolicies,
			}
			stored := storedBasePolicies(policy)
			assert.False(t, stored.IsNull(), "the stored set must not be null")
			assert.True(t, tc.expected.Equal(stored), "expected %s, got %s", tc.expected, stored)

			// Copying a policy into state leaves base_policies alone: the callers set it
			// only while Terraform manages it.
			var state githubPolicyStoreModel
			(&githubPolicyStoreResource{}).updateGitHubPolicyStorePolicyState(policy, &state, false)
			assert.True(t, state.BasePolicies.IsNull(), "base_policies must stay null, got %s", state.BasePolicies)
		})
	}
}

func TestGithubPolicyStoreResource_BasePoliciesAttributeValidators(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name          string
		basePolicies  types.Set
		expectedError string
	}{
		{name: "null", basePolicies: types.SetNull(types.StringType)},
		{name: "unknown", basePolicies: types.SetUnknown(types.StringType)},
		{name: "empty", basePolicies: basePolicySet()},
		{name: "three_bases", basePolicies: basePolicySet("a", "b", "c")},
		{name: "four_bases", basePolicies: basePolicySet("a", "b", "c", "d"), expectedError: "at most 3"},
		{name: "empty_name", basePolicies: basePolicySet("a", ""), expectedError: "must not be empty"},
		{name: "whitespace_name", basePolicies: basePolicySet("  "), expectedError: "must not be empty"},
		{
			name: "unknown_name",
			basePolicies: types.SetValueMust(types.StringType, []attr.Value{
				types.StringValue("a"), types.StringUnknown(),
			}),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			setAttribute, ok := policyStoreSchema(t).Attributes["base_policies"].(schema.SetAttribute)
			require.True(t, ok)
			require.NotEmpty(t, setAttribute.Validators)

			resp := &validator.SetResponse{}
			for _, v := range setAttribute.Validators {
				v.ValidateSet(context.Background(), validator.SetRequest{
					Path:           path.Root("base_policies"),
					PathExpression: path.MatchRoot("base_policies"),
					ConfigValue:    tc.basePolicies,
				}, resp)
			}

			if tc.expectedError == "" {
				assert.False(t, resp.Diagnostics.HasError(), "unexpected error: %v", resp.Diagnostics)
				return
			}
			require.True(t, resp.Diagnostics.HasError(), "expected an error")
			assert.Contains(t, diagnosticsText(resp.Diagnostics), tc.expectedError)
		})
	}
}

func TestGithubPolicyStoreResource_ValidateConfig_BasePolicyCannotBeItself(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name          string
		policyName    types.String
		basePolicies  types.Set
		expectedError string
	}{
		{name: "other_policies", policyName: types.StringValue("app"), basePolicies: basePolicySet("base-a", "base-b")},
		{name: "no_bases", policyName: types.StringValue("app"), basePolicies: types.SetNull(types.StringType)},
		{name: "itself", policyName: types.StringValue("app"), basePolicies: basePolicySet("base-a", "app"), expectedError: "cannot name itself as a base"},
		{name: "unknown_policy_name", policyName: types.StringUnknown(), basePolicies: basePolicySet("app")},
		{name: "unknown_bases", policyName: types.StringValue("app"), basePolicies: types.SetUnknown(types.StringType)},
		{
			name:       "null_base_name",
			policyName: types.StringValue("app"),
			basePolicies: types.SetValueMust(types.StringType, []attr.Value{
				types.StringValue("base-a"), types.StringNull(),
			}),
			expectedError: "base_policies cannot contain null",
		},
		{
			name:       "unknown_base_name",
			policyName: types.StringValue("app"),
			basePolicies: types.SetValueMust(types.StringType, []attr.Value{
				types.StringValue("base-a"), types.StringUnknown(),
			}),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			policySchema := policyStoreSchema(t)

			plan := tfsdk.Plan{Schema: policySchema}
			diags := plan.Set(ctx, policyStoreModelWithBases(tc.policyName, tc.basePolicies))
			require.False(t, diags.HasError(), "building config: %v", diags)

			resp := &resource.ValidateConfigResponse{}
			(&githubPolicyStoreResource{}).ValidateConfig(ctx, resource.ValidateConfigRequest{
				Config: tfsdk.Config{Raw: plan.Raw, Schema: policySchema},
			}, resp)

			if tc.expectedError == "" {
				assert.False(t, resp.Diagnostics.HasError(), "unexpected error: %v", resp.Diagnostics)
				return
			}
			require.True(t, resp.Diagnostics.HasError(), "expected an error")
			assert.Contains(t, diagnosticsText(resp.Diagnostics), tc.expectedError)
		})
	}
}

// When the API refuses a save or a delete because of the base policy rules, the
// diagnostic has to carry the API's own sentence, not the raw status and body.
func TestGithubPolicyStoreResource_APIRejectionIsReadable(t *testing.T) {
	t.Parallel()

	saveRejected := fmt.Errorf("failed to create config: %w", &stepsecurityapi.APIError{
		StatusCode: 400,
		Body:       `"base policy \"missing\" does not exist"` + "\n",
	})
	deleteRejected := fmt.Errorf("failed to delete config: %w", &stepsecurityapi.APIError{
		StatusCode: 409,
		Body:       `{"error":"policy \"app\" is used as a base policy and cannot be deleted","used_by":["team-a","team-b"]}`,
	})
	serverError := fmt.Errorf("failed to create config: %w", &stepsecurityapi.APIError{
		StatusCode: 500,
		Body:       `"error saving policy"`,
	})
	// The API's answer to an endpoint it cannot parse: the message does not say which
	// endpoint, the invalid_endpoints list does.
	endpointsRejected := fmt.Errorf("failed to create config: %w", &stepsecurityapi.APIError{
		StatusCode: 400,
		Body:       `{"error":"Invalid endpoints. No policy changes were saved.","invalid_endpoints":[{"field":"allowed_endpoints","index":1,"value":"registry.npmjs.org","reason":"missing port"}]}`,
	})

	ctx := context.Background()
	policySchema := policyStoreSchema(t)
	model := policyStoreModelWithBases(types.StringValue("app"), basePolicySet("missing"))

	plan := tfsdk.Plan{Schema: policySchema}
	require.False(t, plan.Set(ctx, model).HasError())
	state := tfsdk.State{Schema: policySchema}
	require.False(t, state.Set(ctx, model).HasError())

	testCases := []struct {
		name     string
		run      func(r *githubPolicyStoreResource) diag.Diagnostics
		mockCall string
		mockErr  error
		expected string
		absent   string
	}{
		{
			name:     "create",
			mockCall: "CreateGitHubPolicyStorePolicy",
			mockErr:  saveRejected,
			run: func(r *githubPolicyStoreResource) diag.Diagnostics {
				resp := &resource.CreateResponse{State: tfsdk.State{Schema: policySchema}}
				r.Create(ctx, resource.CreateRequest{Plan: plan}, resp)
				return resp.Diagnostics
			},
			expected: `Failed to create policy: The StepSecurity API rejected the request (HTTP 400): base policy "missing" does not exist`,
			absent:   "body:",
		},
		{
			name:     "update",
			mockCall: "CreateGitHubPolicyStorePolicy",
			mockErr:  saveRejected,
			run: func(r *githubPolicyStoreResource) diag.Diagnostics {
				resp := &resource.UpdateResponse{State: state}
				r.Update(ctx, resource.UpdateRequest{Plan: plan, State: state}, resp)
				return resp.Diagnostics
			},
			expected: `Failed to update policy: The StepSecurity API rejected the request (HTTP 400): base policy "missing" does not exist`,
			absent:   "body:",
		},
		{
			name:     "delete",
			mockCall: "DeleteGitHubPolicyStorePolicy",
			mockErr:  deleteRejected,
			run: func(r *githubPolicyStoreResource) diag.Diagnostics {
				resp := &resource.DeleteResponse{State: state}
				r.Delete(ctx, resource.DeleteRequest{State: state}, resp)
				return resp.Diagnostics
			},
			expected: `Failed to delete policy: The StepSecurity API rejected the request (HTTP 409): policy "app" is used as a base policy and cannot be deleted (used by: "team-a", "team-b"). Remove it from base_policies of the listed policies first, in a separate apply.`,
			absent:   "body:",
		},
		{
			// A refusal with more fields than the message keeps them, so the user
			// still sees which endpoint is wrong.
			name:     "invalid_endpoints_keep_their_detail",
			mockCall: "CreateGitHubPolicyStorePolicy",
			mockErr:  endpointsRejected,
			run: func(r *githubPolicyStoreResource) diag.Diagnostics {
				resp := &resource.CreateResponse{State: tfsdk.State{Schema: policySchema}}
				r.Create(ctx, resource.CreateRequest{Plan: plan}, resp)
				return resp.Diagnostics
			},
			expected: `"value":"registry.npmjs.org","reason":"missing port"`,
			absent:   "body:",
		},
		{
			// Anything that is not a 400 or 409 keeps the full status and body.
			name:     "server_error_keeps_raw_text",
			mockCall: "CreateGitHubPolicyStorePolicy",
			mockErr:  serverError,
			run: func(r *githubPolicyStoreResource) diag.Diagnostics {
				resp := &resource.CreateResponse{State: tfsdk.State{Schema: policySchema}}
				r.Create(ctx, resource.CreateRequest{Plan: plan}, resp)
				return resp.Diagnostics
			},
			expected: `Failed to create policy: Error creating policy: failed to create config: status: 500, body: "error saving policy"`,
			absent:   "rejected the request",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mockClient := &stepsecurityapi.MockStepSecurityClient{}
			if tc.mockCall == "DeleteGitHubPolicyStorePolicy" {
				mockClient.On(tc.mockCall, mock.Anything, "test-org", "app").Return(tc.mockErr)
			} else {
				mockClient.On(tc.mockCall, mock.Anything, mock.Anything).Return(nil, tc.mockErr)
			}

			diags := tc.run(&githubPolicyStoreResource{client: mockClient})

			require.True(t, diags.HasError())
			text := diagnosticsText(diags)
			assert.Contains(t, text, tc.expected)
			assert.NotContains(t, text, tc.absent)
		})
	}
}
