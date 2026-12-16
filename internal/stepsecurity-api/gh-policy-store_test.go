package stepsecurityapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCreateGitHubPolicyStorePolicySecureRegistry checks the three ways a
// save carries secure_registry: absent keeps the stored block, null removes
// it, and a block sets it.
func TestCreateGitHubPolicyStorePolicySecureRegistry(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		policy      GitHubPolicyStorePolicy
		wantPresent bool
		wantRaw     string
	}{
		"left out keeps the stored block": {
			policy: GitHubPolicyStorePolicy{EgressPolicy: "audit"},
		},
		"remove sends null": {
			policy:      GitHubPolicyStorePolicy{EgressPolicy: "audit", RemoveSecureRegistry: true},
			wantPresent: true,
			wantRaw:     `null`,
		},
		"block is sent as is": {
			policy: GitHubPolicyStorePolicy{EgressPolicy: "block", SecureRegistry: map[string]any{
				"enabled": true, "ecosystems": "all",
				"ecosystem-defaults": map[string]any{"block-list": []string{"a@*"}},
			}},
			wantPresent: true,
			wantRaw:     `{"ecosystem-defaults":{"block-list":["a@*"]},"ecosystems":"all","enabled":true}`,
		},
		"remove wins over a block": {
			policy: GitHubPolicyStorePolicy{
				EgressPolicy: "audit", RemoveSecureRegistry: true,
				SecureRegistry: map[string]any{"enabled": true},
			},
			wantPresent: true,
			wantRaw:     `null`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var body map[string]json.RawMessage
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, http.MethodPost, r.Method)
				assert.Equal(t, "/v1/github/acme/actions/policies/prod", r.URL.Path)
				raw, _ := io.ReadAll(r.Body)
				require.NoError(t, json.Unmarshal(raw, &body))
				_, _ = w.Write([]byte(`{"message":"policy saved successfully"}`))
			}))
			defer server.Close()

			tc.policy.Owner, tc.policy.PolicyName = "acme", "prod"
			tc.policy.Attachments = &PolicyAttachments{Clusters: []string{"c1"}}
			warnings, err := newTestClient(server).CreateGitHubPolicyStorePolicy(context.Background(), &tc.policy)
			require.NoError(t, err)
			assert.Empty(t, warnings)

			raw, present := body["secure_registry"]
			assert.Equal(t, tc.wantPresent, present)
			if tc.wantPresent {
				assert.JSONEq(t, tc.wantRaw, string(raw))
			}
			_, hasAttachments := body["attachments"]
			assert.False(t, hasAttachments, "attachments are saved through their own endpoint")
			assert.JSONEq(t, `"`+tc.policy.EgressPolicy+`"`, string(body["egress_policy"]))
		})
	}
}

func TestCreateGitHubPolicyStorePolicyWarnings(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"message":"policy saved successfully","warnings":["pypi: not listed in ecosystems"]}`))
	}))
	defer server.Close()

	warnings, err := newTestClient(server).CreateGitHubPolicyStorePolicy(context.Background(),
		&GitHubPolicyStorePolicy{Owner: "acme", PolicyName: "prod", SecureRegistry: map[string]any{"enabled": true}})
	require.NoError(t, err)
	assert.Equal(t, []string{"pypi: not listed in ecosystems"}, warnings)
}

func TestCreateGitHubPolicyStorePolicyRejectedBlock(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`"invalid secure_registry: ecosystem-defaults.cooldown.days: must be between 0 and 30"`))
	}))
	defer server.Close()

	_, err := newTestClient(server).CreateGitHubPolicyStorePolicy(context.Background(),
		&GitHubPolicyStorePolicy{Owner: "acme", PolicyName: "prod", SecureRegistry: map[string]any{"enabled": true}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid secure_registry: ecosystem-defaults.cooldown.days")
}

func TestGetGitHubPolicyStorePolicySecureRegistry(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Get("source"), "a source header would hide the block's settings")
		_, _ = w.Write([]byte(`{"owner":"acme","policyName":"prod","egress_policy":"block","allowed_endpoints":["github.com:443"],
			"secure_registry":{"enabled":true,"schema-version":1,"ecosystem-defaults":{"cooldown":{"days":7}}}}`))
	}))
	defer server.Close()

	policy, err := newTestClient(server).GetGitHubPolicyStorePolicy(context.Background(), "acme", "prod")
	require.NoError(t, err)
	assert.Equal(t, map[string]any{
		"enabled": true, "schema-version": float64(1),
		"ecosystem-defaults": map[string]any{"cooldown": map[string]any{"days": float64(7)}},
	}, policy.SecureRegistry)
}

// The backend leaves the stored base policies untouched when base_policies is absent or
// null and removes them when it is []. So a save that sets them has to send "no bases"
// as [], and a save that does not set them has to leave the field out.
func TestCreateGitHubPolicyStorePolicy_BasePolicies(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		set          bool
		basePolicies []string
		expected     string // "" when the field must be absent
	}{
		{name: "with_bases", set: true, basePolicies: []string{"base-a", "base-b"}, expected: `["base-a","base-b"]`},
		{name: "nil_bases", set: true, basePolicies: nil, expected: `[]`},
		{name: "empty_bases", set: true, basePolicies: []string{}, expected: `[]`},
		{name: "not_set", set: false, basePolicies: nil},
		{name: "not_set_ignores_names", set: false, basePolicies: []string{"base-a"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var sent map[string]json.RawMessage
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, http.MethodPost, r.Method)
				assert.Equal(t, "/v1/github/test-org/actions/policies/app", r.URL.Path)
				body, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				assert.NoError(t, json.Unmarshal(body, &sent))
				_, _ = w.Write([]byte(`{"message":"policy saved successfully"}`))
			}))
			defer server.Close()

			client := &APIClient{HTTPClient: server.Client(), BaseURL: server.URL, APIKey: "k"}
			_, err := client.CreateGitHubPolicyStorePolicy(context.Background(), &GitHubPolicyStorePolicy{
				Owner:            "test-org",
				PolicyName:       "app",
				EgressPolicy:     "block",
				AllowedEndpoints: []string{"github.com:443"},
				BasePolicies:     tc.basePolicies,
				SetBasePolicies:  tc.set,
			})
			require.NoError(t, err)

			raw, present := sent["base_policies"]
			if tc.expected == "" {
				assert.False(t, present, "base_policies must be left out, got %s", raw)
				return
			}
			require.True(t, present, "base_policies must be in the request body")
			assert.JSONEq(t, tc.expected, string(raw))
		})
	}
}

func TestGetGitHubPolicyStorePolicy_BasePolicies(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		body     string
		expected []string
	}{
		{
			name:     "with_bases",
			body:     `{"owner":"test-org","policyName":"app","egress_policy":"block","allowed_endpoints":[],"base_policies":["base-a","base-b"]}`,
			expected: []string{"base-a", "base-b"},
		},
		{
			name:     "field_absent",
			body:     `{"owner":"test-org","policyName":"app","egress_policy":"block","allowed_endpoints":[]}`,
			expected: nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			client := &APIClient{HTTPClient: server.Client(), BaseURL: server.URL, APIKey: "k"}
			policy, err := client.GetGitHubPolicyStorePolicy(context.Background(), "test-org", "app")
			require.NoError(t, err)
			assert.Equal(t, tc.expected, policy.BasePolicies)
		})
	}
}

// The policy store answers a rejected save with a JSON string and a rejected delete with
// {"error": ..., "used_by": [...]}. Both have to be readable from the returned error.
func TestGitHubPolicyStorePolicy_RejectionsAreAPIErrors(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name            string
		status          int
		body            string
		call            func(c *APIClient) error
		expectedMessage string
		expectedError   string
	}{
		{
			name:   "save_rejected_with_json_string",
			status: http.StatusBadRequest,
			body:   `"base policy \"missing\" does not exist"` + "\n",
			call: func(c *APIClient) error {
				_, err := c.CreateGitHubPolicyStorePolicy(context.Background(), &GitHubPolicyStorePolicy{Owner: "test-org", PolicyName: "app"})
				return err
			},
			expectedMessage: `base policy "missing" does not exist`,
			expectedError:   `failed to create config: status: 400, body: "base policy \"missing\" does not exist"` + "\n",
		},
		{
			name:   "delete_rejected_with_used_by",
			status: http.StatusConflict,
			body:   `{"error":"policy \"base\" is used as a base policy and cannot be deleted","used_by":["app-a","app-b"]}`,
			call: func(c *APIClient) error {
				return c.DeleteGitHubPolicyStorePolicy(context.Background(), "test-org", "base")
			},
			expectedMessage: `policy "base" is used as a base policy and cannot be deleted (used by: "app-a", "app-b")`,
			expectedError:   `failed to delete config: status: 409, body: {"error":"policy \"base\" is used as a base policy and cannot be deleted","used_by":["app-a","app-b"]}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			err := tc.call(&APIClient{HTTPClient: server.Client(), BaseURL: server.URL, APIKey: "k"})
			require.Error(t, err)

			var apiErr *APIError
			require.True(t, errors.As(err, &apiErr), "expected an *APIError in the chain, got %T: %v", err, err)
			assert.Equal(t, tc.status, apiErr.StatusCode)
			assert.Equal(t, tc.expectedMessage, apiErr.Message())
			// The text other callers see (and match on) does not change.
			assert.Equal(t, tc.expectedError, err.Error())
		})
	}
}

func TestAPIError_Message(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		body     string
		expected string
	}{
		{name: "json_string", body: `"a policy can name at most 3 base policies"`, expected: "a policy can name at most 3 base policies"},
		{name: "object_with_error", body: `{"error":"nope"}`, expected: "nope"},
		{name: "object_with_message", body: `{"message":"conflict: cluster already attached"}`, expected: "conflict: cluster already attached"},
		{name: "object_without_known_key", body: `{"detail":"x"}`, expected: `{"detail":"x"}`},
		{
			// The message alone would hide which endpoint is invalid, so the whole body is kept.
			name:     "object_with_more_fields",
			body:     `{"error":"Invalid endpoints. No policy changes were saved.","invalid_endpoints":[{"field":"allowed_endpoints","index":1,"value":"registry.npmjs.org","reason":"missing port"}]}`,
			expected: `{"error":"Invalid endpoints. No policy changes were saved.","invalid_endpoints":[{"field":"allowed_endpoints","index":1,"value":"registry.npmjs.org","reason":"missing port"}]}`,
		},
		{name: "object_with_error_and_used_by", body: `{"error":"in use","used_by":["a"]}`, expected: `in use (used by: "a")`},
		{name: "plain_text", body: "error: unable to save policy\n", expected: "error: unable to save policy"},
		{name: "empty", body: "", expected: ""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.expected, (&APIError{StatusCode: 400, Body: tc.body}).Message())
		})
	}
}
