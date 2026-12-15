package stepsecurityapi

import (
	"context"
	"encoding/json"
	"fmt"
)

// Hierarchical structure for policy attachments
type PolicyAttachments struct {
	Org      *OrgResource `json:"org,omitempty"`
	Clusters []string     `json:"clusters,omitempty"`
}

type OrgResource struct {
	Name       string         `json:"name"`         // org name
	ApplyToOrg bool           `json:"apply_to_org"` // if true, applies to entire org
	Repos      []RepoResource `json:"repos,omitempty"`
}

type RepoResource struct {
	Name        string   `json:"name"`                // repo name
	ApplyToRepo bool     `json:"apply_to_repo"`       // if true, applies to entire repo
	Workflows   []string `json:"workflows,omitempty"` // specific workflows
}

// Main policy struct with embedded policy details
type GitHubPolicyStorePolicy struct {
	Owner                 string          `json:"owner"`
	PolicyName            string          `json:"policyName"`
	AllowedEndpoints      []string        `json:"allowed_endpoints"`
	DeniedEndpoints       []string        `json:"denied_endpoints,omitempty"`
	EgressPolicy          string          `json:"egress_policy"`
	DisableTelemetry      bool            `json:"disable_telemetry"`
	DisableSudo           bool            `json:"disable_sudo"`
	DisableFileMonitoring bool            `json:"disable_file_monitoring"`
	Lockdown              *LockdownConfig `json:"lockdown,omitempty"`
	BasePolicies          []string        `json:"base_policies,omitempty"`
	// SetBasePolicies makes a save send BasePolicies, as [] when it is empty,
	// which removes the stored ones. A save without it leaves the stored base
	// policies untouched, because the API keeps them when the field is absent.
	SetBasePolicies bool               `json:"-"`
	Attachments     *PolicyAttachments `json:"attachments,omitempty"`
	// SecureRegistry is the policy's secure_registry block, keyed as the
	// workflow secure-registry input. GET returns it whole to API-key callers;
	// nil when the policy has none.
	SecureRegistry map[string]any `json:"secure_registry,omitempty"`
	// RemoveSecureRegistry makes a save delete the stored secure_registry
	// block. A save with neither this nor SecureRegistry leaves the stored
	// block untouched, because the API keeps a block that is absent from the
	// request.
	RemoveSecureRegistry bool `json:"-"`
}

// policyStoreSaveRequest is the body of a policy save. secure_registry is
// raw so it can be absent (keep the stored block), null (remove it) or a
// block (set it). base_policies is a pointer so it can be absent (keep the
// stored base policies) or a list, where [] removes them.
type policyStoreSaveRequest struct {
	Owner                 string          `json:"owner"`
	PolicyName            string          `json:"policyName"`
	AllowedEndpoints      []string        `json:"allowed_endpoints"`
	DeniedEndpoints       []string        `json:"denied_endpoints,omitempty"`
	EgressPolicy          string          `json:"egress_policy"`
	DisableTelemetry      bool            `json:"disable_telemetry"`
	DisableSudo           bool            `json:"disable_sudo"`
	DisableFileMonitoring bool            `json:"disable_file_monitoring"`
	Lockdown              *LockdownConfig `json:"lockdown,omitempty"`
	BasePolicies          *[]string       `json:"base_policies,omitempty"`
	SecureRegistry        json.RawMessage `json:"secure_registry,omitempty"`
}

type policyStoreSaveResponse struct {
	Warnings []string `json:"warnings"`
}

type LockdownConfig struct {
	Enabled    bool     `json:"enabled"`
	Detections []string `json:"detections,omitempty"` // List of detections to enable for lockdown (empty = none enabled) "Privileged-Container", "Runner-Worker-Memory-Read", "Reverse-Shell"
}

// CreateGitHubPolicyStorePolicy saves the whole policy (the API upserts) and
// returns the warnings the API reported for its secure_registry block. Warnings
// never fail a save.
func (c *APIClient) CreateGitHubPolicyStorePolicy(ctx context.Context, policy *GitHubPolicyStorePolicy) ([]string, error) {
	if policy == nil {
		return nil, fmt.Errorf("empty policy provided")
	}

	// Attachments are managed by their own endpoint, so they are never sent.
	req := policyStoreSaveRequest{
		Owner:                 policy.Owner,
		PolicyName:            policy.PolicyName,
		AllowedEndpoints:      policy.AllowedEndpoints,
		DeniedEndpoints:       policy.DeniedEndpoints,
		EgressPolicy:          policy.EgressPolicy,
		DisableTelemetry:      policy.DisableTelemetry,
		DisableSudo:           policy.DisableSudo,
		DisableFileMonitoring: policy.DisableFileMonitoring,
		Lockdown:              policy.Lockdown,
	}
	if policy.SetBasePolicies {
		// The API removes the stored base policies only for [], and a nil slice
		// would be sent as null, which it treats as absent.
		basePolicies := policy.BasePolicies
		if basePolicies == nil {
			basePolicies = []string{}
		}
		req.BasePolicies = &basePolicies
	}
	switch {
	case policy.RemoveSecureRegistry:
		req.SecureRegistry = json.RawMessage("null")
	case policy.SecureRegistry != nil:
		raw, err := json.Marshal(policy.SecureRegistry)
		if err != nil {
			return nil, fmt.Errorf("failed to encode secure_registry: %w", err)
		}
		req.SecureRegistry = raw
	}

	URI := fmt.Sprintf("%s/v1/github/%s/actions/policies/%s", c.BaseURL, policy.Owner, policy.PolicyName)
	body, err := c.post(ctx, URI, req)
	if err != nil {
		return nil, fmt.Errorf("failed to create config: %w", err)
	}
	var resp policyStoreSaveResponse
	if len(body) > 0 && json.Unmarshal(body, &resp) == nil {
		return resp.Warnings, nil
	}
	return nil, nil
}

func (c *APIClient) GetGitHubPolicyStorePolicy(ctx context.Context, owner string, policyName string) (*GitHubPolicyStorePolicy, error) {
	URI := fmt.Sprintf("%s/v1/github/%s/actions/policies/%s", c.BaseURL, owner, policyName)
	respBody, err := c.get(ctx, URI)
	if err != nil {
		return nil, fmt.Errorf("failed to get config: %w", err)
	}
	var policy GitHubPolicyStorePolicy
	if err := json.Unmarshal(respBody, &policy); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}
	return &policy, nil
}

func (c *APIClient) DeleteGitHubPolicyStorePolicy(ctx context.Context, owner string, policyName string) error {
	URI := fmt.Sprintf("%s/v1/github/%s/actions/policies/%s", c.BaseURL, owner, policyName)
	_, err := c.delete(ctx, URI)
	if err != nil {
		return fmt.Errorf("failed to delete config: %w", err)
	}
	return nil
}

// New hierarchical attachment request structure
type GitHubPolicyAttachRequest struct {
	Org      *OrgResource `json:"org,omitempty"`
	Clusters []string     `json:"clusters,omitempty"`
}

func (c *APIClient) AttachGitHubPolicyStorePolicy(ctx context.Context, owner string, policyName string, request *GitHubPolicyAttachRequest) error {
	if request == nil {
		return fmt.Errorf("empty attach request provided")
	}
	URI := fmt.Sprintf("%s/v1/github/%s/actions/policies/%s/attach", c.BaseURL, owner, policyName)
	_, err := c.post(ctx, URI, request)
	if err != nil {
		return fmt.Errorf("failed to attach policy: %w", err)
	}
	return nil
}

func (c *APIClient) DetachGitHubPolicyStorePolicy(ctx context.Context, owner string, policyName string) error {
	URI := fmt.Sprintf("%s/v1/github/%s/actions/policies/%s/attach", c.BaseURL, owner, policyName)
	_, err := c.delete(ctx, URI)
	if err != nil {
		return fmt.Errorf("failed to detach policy: %w", err)
	}
	return nil
}
