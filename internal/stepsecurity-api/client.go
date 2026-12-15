package stepsecurityapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

type Client interface {

	// Users
	ListUsers(ctx context.Context) ([]User, error)
	CreateUser(ctx context.Context, user CreateUserRequest) (*CreateUserResponse, error)
	GetUser(ctx context.Context, userID string) (*User, error)
	UpdateUser(ctx context.Context, updateRequest UpdateUserRequest) error
	DeleteUser(ctx context.Context, userID string) error

	// GitHub Notification Settings
	CreateNotificationSettings(ctx context.Context, notificationSettingsReq GitHubNotificationSettingsRequest) error
	GetNotificationSettings(ctx context.Context, owner string) (*NotificationSettings, error)
	UpdateNotificationSettings(ctx context.Context, notificationSettingsReq GitHubNotificationSettingsRequest) error
	DeleteNotificationSettings(ctx context.Context, owner string) error

	// Tenant Notification Settings
	GetTenantNotificationSettings(ctx context.Context) (*TenantNotificationSettings, error)
	UpdateTenantNotificationSettings(ctx context.Context, req TenantNotificationSettings) error
	DeleteTenantNotificationSettings(ctx context.Context) error

	// policy-driven PRs
	CreatePolicyDrivenPRPolicy(ctx context.Context, createRequest PolicyDrivenPRPolicy) error
	GetPolicyDrivenPRPolicy(ctx context.Context, owner string, repos []string) (*PolicyDrivenPRPolicy, error)
	DiscoverPolicyDrivenPRConfig(ctx context.Context, owner string) (*PolicyDrivenPRPolicy, error)
	UpdatePolicyDrivenPRPolicy(ctx context.Context, updateRequest PolicyDrivenPRPolicy, removedRepos []string) error
	DeletePolicyDrivenPRPolicy(ctx context.Context, owner string, repos []string) error
	GetSubscriptionStatus(ctx context.Context, owner, repo string) (*SubscriptionStatus, error)

	// GitHub Policy Store
	CreateGitHubPolicyStorePolicy(ctx context.Context, policy *GitHubPolicyStorePolicy) ([]string, error)
	GetGitHubPolicyStorePolicy(ctx context.Context, owner string, policyName string) (*GitHubPolicyStorePolicy, error)
	DeleteGitHubPolicyStorePolicy(ctx context.Context, owner string, policyName string) error
	AttachGitHubPolicyStorePolicy(ctx context.Context, owner string, policyName string, request *GitHubPolicyAttachRequest) error
	DetachGitHubPolicyStorePolicy(ctx context.Context, owner string, policyName string) error

	// Suppression Rules
	CreateSuppressionRule(ctx context.Context, rule SuppressionRule) (*SuppressionRule, error)
	ReadSuppressionRule(ctx context.Context, ruleID string) (*SuppressionRule, error)
	UpdateSuppressionRule(ctx context.Context, rule SuppressionRule) error
	DeleteSuppressionRule(ctx context.Context, ruleID string) error

	// GitHub Run Policies
	ListRunPolicies(ctx context.Context, owner string) ([]RunPolicy, error)
	CreateRunPolicy(ctx context.Context, owner string, policy CreateRunPolicyRequest) (*RunPolicy, error)
	GetRunPolicy(ctx context.Context, owner string, policyID string) (*RunPolicy, error)
	UpdateRunPolicy(ctx context.Context, owner string, policyID string, policy UpdateRunPolicyRequest) (*RunPolicy, error)
	DeleteRunPolicy(ctx context.Context, owner string, policyID string) error

	GetPRChecksConfig(ctx context.Context, owner string) (GitHubPRChecksConfig, error)
	UpdatePRChecksConfig(ctx context.Context, owner string, req GitHubPRChecksConfig) error
	DeletePRChecksConfig(ctx context.Context, owner string) error

	// GitHub PR Template
	GetGitHubPRTemplate(ctx context.Context, owner string) (*GitHubPRTemplate, error)
	UpdateGitHubPRTemplate(ctx context.Context, owner string, template GitHubPRTemplate) error
	DeleteGitHubPRTemplate(ctx context.Context, owner string) error

	// GitHub PAT Governance Policy
	GetPATGovernancePolicy(ctx context.Context, owner string) (*PATGovernancePolicy, error)
	UpdatePATGovernancePolicy(ctx context.Context, owner string, policy PATGovernancePolicy) error
	DeletePATGovernancePolicy(ctx context.Context, owner string) error
	GetTenantPATGovernancePolicy(ctx context.Context) (*PATGovernancePolicy, error)
	UpdateTenantPATGovernancePolicy(ctx context.Context, policy PATGovernancePolicy) error
	DeleteTenantPATGovernancePolicy(ctx context.Context) error

	// GitHub PAT exemptions (organization registry, or tenant-wide when organization is empty)
	ListPATExemptions(ctx context.Context, organization string) ([]PATExemption, error)
	UpsertPATExemption(ctx context.Context, organization string, record PATExemption) (*PATExemption, error)
	DeletePATExemption(ctx context.Context, organization, key string) error

	// Custom Roles
	ListRoles(ctx context.Context) ([]Role, error)
	CreateRole(ctx context.Context, req CreateRoleRequest) (*Role, error)
	GetRole(ctx context.Context, roleID string) (*Role, error)
	UpdateRole(ctx context.Context, roleID string, req UpdateRoleRequest) (*Role, error)
	DeleteRole(ctx context.Context, roleID string) error
	GetPermissionCatalog(ctx context.Context) (*FeatureCatalog, error)

	// Secure Registry Policy
	GetRegistryControls(ctx context.Context, registry string) (*SecureRegistryControls, error)
	UpsertRegistryControls(ctx context.Context, registry string, req UpsertSecureRegistryControlsRequest) (*SecureRegistryControls, error)
	DeleteRegistryControls(ctx context.Context, registry string) error

	// Developer MDM Policies
	CreateDeveloperMDMPolicy(ctx context.Context, req DeveloperMDMPolicyRequest) (*DeveloperMDMPolicy, error)
	ListDeveloperMDMPolicies(ctx context.Context) ([]DeveloperMDMPolicy, error)
	GetDeveloperMDMPolicy(ctx context.Context, policyID string) (*DeveloperMDMPolicy, error)
	UpdateDeveloperMDMPolicy(ctx context.Context, policyID string, req DeveloperMDMPolicyRequest) (*DeveloperMDMPolicy, error)
	DeleteDeveloperMDMPolicy(ctx context.Context, policyID string) error

	// Developer MDM Profiles
	CreateDeveloperMDMProfile(ctx context.Context, req DeveloperMDMProfileRequest) (*DeveloperMDMProfile, error)
	ListDeveloperMDMProfiles(ctx context.Context) ([]DeveloperMDMProfile, error)
	GetDeveloperMDMProfile(ctx context.Context, profileID string) (*DeveloperMDMProfile, error)
	UpdateDeveloperMDMProfile(ctx context.Context, profileID string, req DeveloperMDMProfileRequest) (*DeveloperMDMProfile, error)
	DeleteDeveloperMDMProfile(ctx context.Context, profileID string) error

	// Developer MDM Export and Compliance
	ExportDeveloperMDMProfile(ctx context.Context, profileID, os, category, target, format string) (*DeveloperMDMExportArtifact, error)
	GetDeveloperMDMDeviceCompliance(ctx context.Context, deviceID string) (*DeveloperMDMDeviceComplianceResponse, error)
	GetDeveloperMDMProfileCompliance(ctx context.Context, profileID string) (*DeveloperMDMProfileComplianceResponse, error)
}

type APIClient struct {
	HTTPClient *http.Client
	BaseURL    string
	APIKey     string
	Customer   string
}

// APIError is a response the API answered with a non-success status.
type APIError struct {
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("status: %d, body: %s", e.StatusCode, e.Body)
}

// Message returns the human-readable part of the response body: the body itself when it
// is a JSON string, or the "error" / "message" field of a JSON object, followed by the
// "used_by" names when the API lists them. Any other body is returned trimmed, and so is
// an object with more fields than these: they carry detail the message alone leaves out,
// such as which endpoints the API found invalid.
func (e *APIError) Message() string {
	body := strings.TrimSpace(e.Body)

	var text string
	if err := json.Unmarshal([]byte(body), &text); err == nil {
		return text
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &fields); err != nil {
		return body
	}
	for name := range fields {
		if name != "error" && name != "message" && name != "used_by" {
			return body
		}
	}

	var object struct {
		Error   string   `json:"error"`
		Message string   `json:"message"`
		UsedBy  []string `json:"used_by"`
	}
	if err := json.Unmarshal([]byte(body), &object); err != nil {
		return body
	}
	message := object.Error
	if message == "" {
		message = object.Message
	}
	if message == "" {
		return body
	}
	if len(object.UsedBy) > 0 {
		quoted := make([]string, len(object.UsedBy))
		for i, name := range object.UsedBy {
			quoted[i] = strconv.Quote(name)
		}
		message += " (used by: " + strings.Join(quoted, ", ") + ")"
	}
	return message
}

type HTTPRequestOpts func(req *http.Request)

func WithHttpHeaders(headers map[string]string) HTTPRequestOpts {
	return func(req *http.Request) {
		for key, val := range headers {
			req.Header.Set(key, val)
		}
	}
}

func NewClient(baseURL, apiKey, customer string) (Client, error) {
	return &APIClient{
		HTTPClient: &http.Client{},
		BaseURL:    baseURL,
		APIKey:     apiKey,
		Customer:   customer,
	}, nil
}

func (c *APIClient) do(req *http.Request, opts ...HTTPRequestOpts) ([]byte, error) {
	if req == nil {
		return nil, nil
	}

	for _, opt := range opts {
		opt(req)
	}

	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	res, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	//nolint:errcheck
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}

	if res.StatusCode == http.StatusOK || res.StatusCode == http.StatusCreated || res.StatusCode == http.StatusNoContent {
		return body, err
	}

	return nil, &APIError{StatusCode: res.StatusCode, Body: string(body)}
}

func (c *APIClient) get(ctx context.Context, URI string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", URI, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	return c.do(req)
}

func (c *APIClient) update(ctx context.Context, URI string, payload any, method string, opts ...HTTPRequestOpts) ([]byte, error) {
	reqBody, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal config: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, URI, bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	return c.do(httpReq, opts...)
}

func (c *APIClient) post(ctx context.Context, URI string, payload any, opts ...HTTPRequestOpts) ([]byte, error) {
	return c.update(ctx, URI, payload, "POST", opts...)
}

func (c *APIClient) put(ctx context.Context, URI string, payload any) ([]byte, error) {
	return c.update(ctx, URI, payload, "PUT")
}

func (c *APIClient) delete(ctx context.Context, URI string) ([]byte, error) {
	httpReq, err := http.NewRequestWithContext(ctx, "DELETE", URI, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	return c.do(httpReq)
}
