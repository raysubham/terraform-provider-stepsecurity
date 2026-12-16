package provider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// fakePolicyStoreBackend stands in for GET/POST/DELETE
// /v1/github/{owner}/actions/policies/{name}. It copies the API's rules for
// secure_registry: a save without the key keeps the stored block, null
// removes it, a block is stamped with schema-version 1, and a block equal to
// the stored one is not written. GET returns the whole block to API-key
// callers.
type fakePolicyStoreBackend struct {
	mu       sync.Mutex
	policies map[string]map[string]json.RawMessage
	blocks   map[string]map[string]any
	// blockWrites counts saves that changed a stored block.
	blockWrites int
	// reject makes every save of a secure_registry block fail validation.
	reject bool
}

func newFakePolicyStoreBackend() *fakePolicyStoreBackend {
	return &fakePolicyStoreBackend{
		policies: map[string]map[string]json.RawMessage{},
		blocks:   map[string]map[string]any{},
	}
}

func (b *fakePolicyStoreBackend) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	parts := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
	if len(parts) != 6 || parts[0] != "v1" || parts[1] != "github" || parts[3] != "actions" || parts[4] != "policies" {
		http.Error(w, "unexpected path: "+req.URL.Path, http.StatusNotFound)
		return
	}
	key := parts[2] + "/" + parts[5]
	w.Header().Set("Content-Type", "application/json")

	b.mu.Lock()
	defer b.mu.Unlock()

	switch req.Method {
	case http.MethodGet:
		policy, ok := b.policies[key]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `"error getting policy"`)
			return
		}
		out := map[string]any{}
		for k, v := range policy {
			out[k] = v
		}
		if block, ok := b.blocks[key]; ok {
			out["secure_registry"] = block
		}
		_ = json.NewEncoder(w).Encode(out)
	case http.MethodPost:
		body, _ := io.ReadAll(req.Body)
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(body, &fields); err != nil {
			http.Error(w, "unparseable body", http.StatusBadRequest)
			return
		}
		raw, present := fields["secure_registry"]
		delete(fields, "secure_registry")
		var warnings []string
		switch {
		case !present:
		case bytes.Equal(bytes.TrimSpace(raw), []byte("null")):
			if _, ok := b.blocks[key]; ok {
				delete(b.blocks, key)
				b.blockWrites++
			}
		default:
			var block map[string]any
			if err := json.Unmarshal(raw, &block); err != nil || block == nil {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `"invalid secure_registry: must be a JSON object"`)
				return
			}
			if _, ok := block["schema-version"]; !ok {
				block["schema-version"] = float64(1)
			}
			stored, _ := json.Marshal(b.blocks[key])
			incoming, _ := json.Marshal(block)
			if !bytes.Equal(stored, incoming) {
				if b.reject {
					w.WriteHeader(http.StatusBadRequest)
					fmt.Fprint(w, `"invalid secure_registry: ecosystem-defaults.cooldown.days: must be a whole number of days"`)
					return
				}
				b.blocks[key] = block
				b.blockWrites++
				warnings = []string{"pypi: pipelines do not support this ecosystem yet"}
			}
		}
		b.policies[key] = fields
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "policy saved successfully", "warnings": warnings})
	case http.MethodDelete:
		delete(b.policies, key)
		delete(b.blocks, key)
		fmt.Fprint(w, `{"message":"policy deleted successfully"}`)
	default:
		http.Error(w, "unexpected method "+req.Method, http.StatusMethodNotAllowed)
	}
}

func (b *fakePolicyStoreBackend) block(key string) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	block, ok := b.blocks[key]
	if !ok {
		return "", false
	}
	raw, _ := json.Marshal(block)
	return string(raw), true
}

func (b *fakePolicyStoreBackend) setBlock(key, raw string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var block map[string]any
	if err := json.Unmarshal([]byte(raw), &block); err != nil {
		panic(err)
	}
	b.blocks[key] = block
}

func (b *fakePolicyStoreBackend) writes() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.blockWrites
}

// expectBlock checks the stored block, compared as JSON.
func (b *fakePolicyStoreBackend) expectBlock(key, want string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		got, ok := b.block(key)
		if !ok {
			return fmt.Errorf("no secure_registry block stored for %s", key)
		}
		var w any
		if err := json.Unmarshal([]byte(want), &w); err != nil {
			return err
		}
		normalized, _ := json.Marshal(w)
		if got != string(normalized) {
			return fmt.Errorf("stored block:\n got %s\nwant %s", got, normalized)
		}
		return nil
	}
}

func (b *fakePolicyStoreBackend) expectNoBlock(key string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		if got, ok := b.block(key); ok {
			return fmt.Errorf("expected no secure_registry block for %s, got %s", key, got)
		}
		return nil
	}
}

func testAccPolicyStoreSecureRegistry(t *testing.T, backend *fakePolicyStoreBackend, steps []resource.TestStep) {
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

	resource.Test(t, resource.TestCase{ProtoV6ProviderFactories: testAccProtoV6ProviderFactories, Steps: steps})
}

const (
	srPolicyAddress = "stepsecurity_github_policy_store.test"
	srPolicyKey     = "acme/prod"
)

func srPolicyConfig(secureRegistry string) string {
	return fmt.Sprintf(`
resource "stepsecurity_github_policy_store" "test" {
  owner         = "acme"
  policy_name   = "prod"
  egress_policy = "block"
%s
}
`, secureRegistry)
}

func expectEmptyPlan() resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{plancheck.ExpectEmptyPlan()}}
}

func TestAccPolicyStoreSecureRegistryLifecycle(t *testing.T) {
	backend := newFakePolicyStoreBackend()

	full := srPolicyConfig(`
  secure_registry = {
    enabled              = true
    cooldown_days        = 7
    cooldown_exemptions  = ["left-pad@1.3.1", "@acme/*"]
    typosquatting        = true
    compromised_packages = true
    block_list           = true
    block_list_patterns  = ["evil@*"]
  }
`)
	narrowed := srPolicyConfig(`
  secure_registry = {
    enabled       = true
    ecosystems    = ["npm"]
    cooldown_days = 7
    block_list    = true
  }
`)
	longerCooldown := srPolicyConfig(`
  secure_registry = {
    enabled       = true
    ecosystems    = ["npm"]
    cooldown_days = 14
    block_list    = true
  }
`)
	var writesAfterCreate int

	testAccPolicyStoreSecureRegistry(t, backend, []resource.TestStep{
		resource.TestStep{
			Config: full,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(srPolicyAddress, "secure_registry.enabled", "true"),
				resource.TestCheckResourceAttr(srPolicyAddress, "secure_registry.ecosystems.#", "1"),
				resource.TestCheckTypeSetElemAttr(srPolicyAddress, "secure_registry.ecosystems.*", "*"),
				resource.TestCheckResourceAttr(srPolicyAddress, "secure_registry.cooldown_exemptions.#", "2"),
				backend.expectBlock(srPolicyKey, `{
					"enabled": true, "ecosystems": "all", "schema-version": 1,
					"ecosystem-defaults": {
						"cooldown": {"days": 7, "exemptions": ["@acme/*", "left-pad@1.3.1"]},
						"typosquatting": true, "compromised": true, "block-list": ["evil@*"]
					}}`),
				func(*terraform.State) error { writesAfterCreate = backend.writes(); return nil },
			),
		},
		// Re-applying the same config changes nothing, here or in the API.
		{Config: full, ConfigPlanChecks: expectEmptyPlan()},
		{
			Config: full,
			Check: func(*terraform.State) error {
				if backend.writes() != writesAfterCreate {
					return fmt.Errorf("an unchanged block was written again")
				}
				return nil
			},
		},
		{
			ResourceName:      srPolicyAddress,
			ImportState:       true,
			ImportStateVerify: true,
			ImportStateId:     "acme:::prod",
		},
		// Narrowing to npm and dropping settings hands them back to the tenant.
		{
			Config: narrowed,
			Check: backend.expectBlock(srPolicyKey, `{
				"enabled": true, "ecosystems": ["npm"], "schema-version": 1,
				"ecosystem-defaults": {"cooldown": {"days": 7}, "block-list": true}}`),
		},
		// Settings added outside Terraform are not shown as changes...
		{
			PreConfig: func() {
				backend.setBlock(srPolicyKey, `{
					"enabled": true, "ecosystems": ["npm"], "schema-version": 1, "inherit": "none",
					"npm": {"lockfile-resolved": "omit"},
					"ecosystem-defaults": {"mode": "audit", "cooldown": {"days": 7}, "block-list": true}}`)
			},
			Config:           narrowed,
			ConfigPlanChecks: expectEmptyPlan(),
		},
		// ...and survive a Terraform change.
		{
			Config: longerCooldown,
			Check: backend.expectBlock(srPolicyKey, `{
				"enabled": true, "ecosystems": ["npm"], "schema-version": 1, "inherit": "none",
				"npm": {"lockfile-resolved": "omit"},
				"ecosystem-defaults": {"mode": "audit", "cooldown": {"days": 14}, "block-list": true}}`),
		},
		// Removing the block from config deletes it.
		{
			Config: srPolicyConfig(""),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckNoResourceAttr(srPolicyAddress, "secure_registry"),
				backend.expectNoBlock(srPolicyKey),
			),
		},
		{Config: srPolicyConfig(""), ConfigPlanChecks: expectEmptyPlan()},
	})
}

// TestAccPolicyStoreSecureRegistryLeftOutIsNotManaged: a config without the
// block never touches one saved outside Terraform, such as in the console.
func TestAccPolicyStoreSecureRegistryLeftOutIsNotManaged(t *testing.T) {
	backend := newFakePolicyStoreBackend()
	consoleBlock := `{"enabled": true, "schema-version": 1, "ecosystem-defaults": {"compromised": true}}`

	testAccPolicyStoreSecureRegistry(t, backend, []resource.TestStep{
		resource.TestStep{Config: srPolicyConfig(""), Check: backend.expectNoBlock(srPolicyKey)},
		resource.TestStep{
			PreConfig:        func() { backend.setBlock(srPolicyKey, consoleBlock) },
			Config:           srPolicyConfig(""),
			ConfigPlanChecks: expectEmptyPlan(),
		},
		// An unrelated change keeps the console's block.
		resource.TestStep{
			Config: strings.Replace(srPolicyConfig(""), `"block"`, `"audit"`, 1),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(srPolicyAddress, "egress_policy", "audit"),
				backend.expectBlock(srPolicyKey, consoleBlock),
			),
		},
	})
}

// TestAccPolicyStoreSecureRegistryRemovedOutsideTerraform: a managed block
// deleted elsewhere is planned to be put back.
func TestAccPolicyStoreSecureRegistryRemovedOutsideTerraform(t *testing.T) {
	backend := newFakePolicyStoreBackend()
	config := srPolicyConfig(`
  secure_registry = { enabled = true }
`)
	testAccPolicyStoreSecureRegistry(t, backend, []resource.TestStep{
		resource.TestStep{Config: config},
		resource.TestStep{
			PreConfig: func() {
				backend.mu.Lock()
				delete(backend.blocks, srPolicyKey)
				backend.mu.Unlock()
			},
			Config: config,
			Check:  backend.expectBlock(srPolicyKey, `{"enabled": true, "ecosystems": "all", "schema-version": 1}`),
		},
	})
}

// TestAccPolicyStoreSecureRegistryUnknownValues: values known only at apply
// time, such as another resource's output, pass validation and apply.
func TestAccPolicyStoreSecureRegistryUnknownValues(t *testing.T) {
	backend := newFakePolicyStoreBackend()
	config := `
resource "terraform_data" "ecosystems" {
  input = ["npm"]
}

resource "terraform_data" "patterns" {
  input = ["evil@*"]
}

resource "terraform_data" "block_list" {
  input = true
}
` + srPolicyConfig(`
  secure_registry = {
    enabled             = true
    ecosystems          = terraform_data.ecosystems.output
    block_list          = terraform_data.block_list.output
    block_list_patterns = terraform_data.patterns.output
  }
`)
	testAccPolicyStoreSecureRegistry(t, backend, []resource.TestStep{
		resource.TestStep{
			Config: config,
			Check: backend.expectBlock(srPolicyKey, `{
				"enabled": true, "ecosystems": ["npm"], "schema-version": 1,
				"ecosystem-defaults": {"block-list": ["evil@*"]}}`),
		},
		resource.TestStep{Config: config, ConfigPlanChecks: expectEmptyPlan()},
	})
}

func TestAccPolicyStoreSecureRegistryInvalidConfig(t *testing.T) {
	cases := map[string]struct {
		block   string
		wantErr string
	}{
		"star with a named ecosystem": {
			block:   `{ enabled = true, ecosystems = ["*", "npm"] }`,
			wantErr: `cannot be combined with named ecosystems`,
		},
		"ecosystem the console does not offer": {
			block:   `{ enabled = true, ecosystems = ["pypi"] }`,
			wantErr: `value must be one of`,
		},
		"no ecosystems": {
			block:   `{ enabled = true, ecosystems = [] }`,
			wantErr: `set must contain at least 1 elements`,
		},
		"patterns without the block list": {
			block:   `{ enabled = true, block_list_patterns = ["a@*"] }`,
			wantErr: `block_list_patterns needs block_list = true`,
		},
		"patterns with the block list off": {
			block:   `{ enabled = true, block_list = false, block_list_patterns = ["a@*"] }`,
			wantErr: `block_list_patterns needs block_list = true`,
		},
		"cooldown too long": {
			block:   `{ enabled = true, cooldown_days = 31 }`,
			wantErr: `must be between 0 and 30`,
		},
		"empty exemptions": {
			block:   `{ enabled = true, cooldown_exemptions = [] }`,
			wantErr: `set must contain at least 1 elements`,
		},
		"empty pattern": {
			block:   `{ enabled = true, block_list = true, block_list_patterns = [""] }`,
			wantErr: `string length must be between 1 and 256`,
		},
		"enabled left out": {
			block:   `{ cooldown_days = 3 }`,
			wantErr: `attribute "enabled" is required`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			testAccPolicyStoreSecureRegistry(t, newFakePolicyStoreBackend(), []resource.TestStep{{
				Config:   srPolicyConfig("  secure_registry = " + tc.block),
				PlanOnly: true,
				// Terraform wraps long messages, so any whitespace matches a space.
				ExpectError: regexp.MustCompile(strings.ReplaceAll(regexp.QuoteMeta(tc.wantErr), " ", `\s+`)),
			}})
		})
	}
}

func TestAccPolicyStoreSecureRegistryRejectedByAPI(t *testing.T) {
	backend := newFakePolicyStoreBackend()
	backend.reject = true
	testAccPolicyStoreSecureRegistry(t, backend, []resource.TestStep{{
		Config:      srPolicyConfig(`  secure_registry = { enabled = true, cooldown_days = 3 }`),
		ExpectError: regexp.MustCompile(`Invalid secure_registry`),
	}})
}
