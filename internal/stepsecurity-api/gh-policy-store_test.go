package stepsecurityapi

import (
	"context"
	"encoding/json"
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
