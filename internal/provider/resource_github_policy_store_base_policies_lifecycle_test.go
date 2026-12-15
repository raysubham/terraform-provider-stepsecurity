package provider

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// fakeBasePolicyBackend stands in for POST/GET/DELETE
// /v1/github/{owner}/actions/policies/{policy_name}. It copies the parts of the API that
// base policies depend on:
//   - a save without base_policies (absent or null) leaves the stored bases as they are,
//     and [] removes them;
//   - GET leaves base_policies out when the policy has none;
//   - a save that breaks a base policy rule is answered 400 with a JSON string;
//   - deleting a policy that is used as a base is answered 409 with {"error", "used_by"}.
//
// Only the rules these tests need are copied: existence, one level, and matching list type.
type fakeBasePolicyBackend struct {
	mu       sync.Mutex
	policies map[string]*fakeStoredPolicy
	// saves keeps the raw body of every save, per policy name, in order.
	saves map[string][]map[string]json.RawMessage
	// withoutBasePolicies makes the fake behave like an API from before base policies:
	// base_policies is ignored on save and never returned.
	withoutBasePolicies bool
	// deletes counts the DELETE calls per policy name.
	deletes map[string]int
}

type fakeStoredPolicy struct {
	Owner                 string   `json:"owner"`
	PolicyName            string   `json:"policyName"`
	AllowedEndpoints      []string `json:"allowed_endpoints"`
	DeniedEndpoints       []string `json:"denied_endpoints,omitempty"`
	EgressPolicy          string   `json:"egress_policy"`
	DisableTelemetry      bool     `json:"disable_telemetry"`
	DisableSudo           bool     `json:"disable_sudo"`
	DisableFileMonitoring bool     `json:"disable_file_monitoring"`
	BasePolicies          []string `json:"base_policies,omitempty"`
}

type fakePolicySaveRequest struct {
	AllowedEndpoints      []string  `json:"allowed_endpoints"`
	DeniedEndpoints       []string  `json:"denied_endpoints"`
	EgressPolicy          string    `json:"egress_policy"`
	DisableTelemetry      bool      `json:"disable_telemetry"`
	DisableSudo           bool      `json:"disable_sudo"`
	DisableFileMonitoring bool      `json:"disable_file_monitoring"`
	BasePolicies          *[]string `json:"base_policies"`
}

func newFakeBasePolicyBackend() *fakeBasePolicyBackend {
	return &fakeBasePolicyBackend{
		policies: map[string]*fakeStoredPolicy{},
		saves:    map[string][]map[string]json.RawMessage{},
		deletes:  map[string]int{},
	}
}

func fakePolicyListType(p *fakeStoredPolicy) string {
	switch {
	case len(p.DeniedEndpoints) > 0:
		return "a deny list"
	case len(p.AllowedEndpoints) > 0:
		return "an allow list"
	}
	return ""
}

// usersOf returns the policies that name baseName as a base, sorted. Callers hold b.mu.
func (b *fakeBasePolicyBackend) usersOf(baseName string) []string {
	var users []string
	for name, p := range b.policies {
		if slices.Contains(p.BasePolicies, baseName) {
			users = append(users, name)
		}
	}
	sort.Strings(users)
	return users
}

// validate applies the copied base policy rules to the policy as it will be stored.
// Callers hold b.mu.
func (b *fakeBasePolicyBackend) validate(name string, effective *fakeStoredPolicy) string {
	if users := b.usersOf(name); len(effective.BasePolicies) > 0 && len(users) > 0 {
		quoted := make([]string, len(users))
		for i, u := range users {
			quoted[i] = strconv.Quote(u)
		}
		return fmt.Sprintf("policy %q is used as a base by %s, so it cannot name base policies itself", name, strings.Join(quoted, ", "))
	}
	ownType := fakePolicyListType(effective)
	for _, baseName := range effective.BasePolicies {
		base, ok := b.policies[baseName]
		if !ok {
			return fmt.Sprintf("base policy %q does not exist", baseName)
		}
		if len(base.BasePolicies) > 0 {
			return fmt.Sprintf("base policy %q names base policies itself; bases go one level deep", baseName)
		}
		if baseType := fakePolicyListType(base); ownType != "" && baseType != "" && ownType != baseType {
			return fmt.Sprintf("base policy %q is %s and cannot be used by a policy that is %s", baseName, baseType, ownType)
		}
	}
	return ""
}

func (b *fakeBasePolicyBackend) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	// /v1/github/{owner}/actions/policies/{policy_name}
	parts := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
	if len(parts) != 6 || parts[0] != "v1" || parts[1] != "github" || parts[3] != "actions" || parts[4] != "policies" {
		http.Error(w, "unexpected path: "+req.URL.Path, http.StatusNotFound)
		return
	}
	owner, name := parts[2], parts[5]
	w.Header().Set("Content-Type", "application/json")
	respond := func(status int, body any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	switch req.Method {
	case http.MethodGet:
		stored, ok := b.policies[name]
		if !ok {
			respond(http.StatusBadRequest, "error getting policy")
			return
		}
		respond(http.StatusOK, stored)

	case http.MethodPost:
		body, err := io.ReadAll(req.Body)
		if err != nil {
			respond(http.StatusBadRequest, "error reading request body")
			return
		}
		var raw map[string]json.RawMessage
		var incoming fakePolicySaveRequest
		if json.Unmarshal(body, &raw) != nil || json.Unmarshal(body, &incoming) != nil {
			respond(http.StatusBadRequest, "error reading request body")
			return
		}
		b.saves[name] = append(b.saves[name], raw)

		effective := fakeStoredPolicy{Owner: owner, PolicyName: name}
		if stored, ok := b.policies[name]; ok {
			effective = *stored
		}
		effective.AllowedEndpoints = incoming.AllowedEndpoints
		effective.DeniedEndpoints = incoming.DeniedEndpoints
		effective.EgressPolicy = incoming.EgressPolicy
		effective.DisableTelemetry = incoming.DisableTelemetry
		effective.DisableSudo = incoming.DisableSudo
		effective.DisableFileMonitoring = incoming.DisableFileMonitoring
		if incoming.BasePolicies != nil && !b.withoutBasePolicies {
			effective.BasePolicies = nil
			if len(*incoming.BasePolicies) > 0 {
				effective.BasePolicies = slices.Clone(*incoming.BasePolicies)
			}
		}
		if message := b.validate(name, &effective); message != "" {
			respond(http.StatusBadRequest, message)
			return
		}
		b.policies[name] = &effective
		respond(http.StatusOK, map[string]any{"message": "policy saved successfully"})

	case http.MethodDelete:
		b.deletes[name]++
		if users := b.usersOf(name); len(users) > 0 {
			respond(http.StatusConflict, map[string]any{
				"error":   fmt.Sprintf("policy %q is used as a base policy and cannot be deleted", name),
				"used_by": users,
			})
			return
		}
		delete(b.policies, name)
		respond(http.StatusOK, map[string]any{"message": "policy deleted successfully"})

	default:
		http.Error(w, "unexpected method "+req.Method, http.StatusMethodNotAllowed)
	}
}

// bases returns the stored base policies of a policy and whether the policy exists.
func (b *fakeBasePolicyBackend) bases(name string) ([]string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	stored, ok := b.policies[name]
	if !ok {
		return nil, false
	}
	return slices.Clone(stored.BasePolicies), true
}

// setBases changes a policy behind Terraform's back.
func (b *fakeBasePolicyBackend) setBases(name string, bases ...string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.policies[name].BasePolicies = bases
}

// put stores a policy that Terraform does not manage.
func (b *fakeBasePolicyBackend) put(p fakeStoredPolicy) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.policies[p.PolicyName] = &p
}

func (b *fakeBasePolicyBackend) deleteCalls(name string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.deletes[name]
}

func (b *fakeBasePolicyBackend) remove(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.policies, name)
}

// lastSentBases returns base_policies exactly as the last save of the policy carried it.
func (b *fakeBasePolicyBackend) lastSentBases(name string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	saves := b.saves[name]
	if len(saves) == 0 {
		return "", fmt.Errorf("policy %q was never saved", name)
	}
	raw, ok := saves[len(saves)-1]["base_policies"]
	if !ok {
		return "", fmt.Errorf("the last save of %q did not carry base_policies", name)
	}
	return string(raw), nil
}

func (b *fakeBasePolicyBackend) checkSentBases(name, expected string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		sent, err := b.lastSentBases(name)
		if err != nil {
			return err
		}
		if sent != expected {
			return fmt.Errorf("last save of %q sent base_policies %s, expected %s", name, sent, expected)
		}
		return nil
	}
}

// checkBasesNotSent passes when the last save of the policy left base_policies out, which
// is what makes the API keep the base policies it holds.
func (b *fakeBasePolicyBackend) checkBasesNotSent(name string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		b.mu.Lock()
		defer b.mu.Unlock()
		saves := b.saves[name]
		if len(saves) == 0 {
			return fmt.Errorf("policy %q was never saved", name)
		}
		if raw, ok := saves[len(saves)-1]["base_policies"]; ok {
			return fmt.Errorf("last save of %q sent base_policies %s, expected the field to be left out", name, raw)
		}
		return nil
	}
}

func (b *fakeBasePolicyBackend) checkStoredBases(name string, expected ...string) resource.TestCheckFunc {
	return func(*terraform.State) error {
		stored, ok := b.bases(name)
		if !ok {
			return fmt.Errorf("policy %q is not in the backend", name)
		}
		if !slices.Equal(stored, expected) {
			return fmt.Errorf("backend holds base policies %v for %q, expected %v", stored, name, expected)
		}
		return nil
	}
}

func testAccPolicyStore(t *testing.T, backend *fakeBasePolicyBackend, steps ...resource.TestStep) {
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

	resource.Test(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps:                    steps,
	})
}

// policyStoreFixture renders one allow-list policy. basePolicies is the right-hand side of
// base_policies, or "" to leave the attribute out.
func policyStoreFixture(label, policyName, basePolicies string) string {
	return policyStoreFixtureWithEndpoint(label, policyName, "github.com:443", basePolicies)
}

// policyStoreFixtureWithEndpoint is policyStoreFixture with the one allowed endpoint
// given, for a test that needs an update that has nothing to do with base policies.
func policyStoreFixtureWithEndpoint(label, policyName, endpoint, basePolicies string) string {
	attribute := ""
	if basePolicies != "" {
		attribute = "\n  base_policies     = " + basePolicies
	}
	return fmt.Sprintf(`
resource "stepsecurity_github_policy_store" %q {
  owner             = "step-terraform-tests"
  policy_name       = %q
  egress_policy     = "block"
  allowed_endpoints = [%q]%s
}
`, label, policyName, endpoint, attribute)
}

// terraformErrorPattern matches text in Terraform's error output, which wraps long lines.
func terraformErrorPattern(text string) *regexp.Regexp {
	words := strings.Fields(text)
	for i, word := range words {
		words[i] = regexp.QuoteMeta(word)
	}
	return regexp.MustCompile(strings.Join(words, `\s+`))
}

func expectUpdate(address string) resource.ConfigPlanChecks {
	return resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
		plancheck.ExpectResourceAction(address, plancheck.ResourceActionUpdate),
	}}
}

const (
	policyStoreAppAddress = "stepsecurity_github_policy_store.app"
	policyStoreBaseA      = "stepsecurity_github_policy_store.base_a.policy_name"
	policyStoreBaseB      = "stepsecurity_github_policy_store.base_b.policy_name"
)

// TestAccPolicyStoreNoBasePolicies: a policy without bases plans clean either way. With
// the attribute left out nothing is sent and state has no base_policies; with [] the
// empty list is sent.
func TestAccPolicyStoreNoBasePolicies(t *testing.T) {
	t.Run("attribute_omitted", func(t *testing.T) {
		backend := newFakeBasePolicyBackend()
		config := policyStoreFixture("app", "app", "")
		testAccPolicyStore(t, backend,
			resource.TestStep{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckNoResourceAttr(policyStoreAppAddress, "base_policies.#"),
					backend.checkBasesNotSent("app"),
				),
			},
			resource.TestStep{Config: config, ConfigPlanChecks: expectEmptyPlan()},
		)
	})

	t.Run("empty_list", func(t *testing.T) {
		backend := newFakeBasePolicyBackend()
		config := policyStoreFixture("app", "app", "[]")
		testAccPolicyStore(t, backend,
			resource.TestStep{
				Config: config,
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr(policyStoreAppAddress, "base_policies.#", "0"),
					backend.checkSentBases("app", "[]"),
				),
			},
			resource.TestStep{Config: config, ConfigPlanChecks: expectEmptyPlan()},
		)
	})
}

// TestAccPolicyStoreUnmanagedBasePoliciesAreKept: while the config leaves base_policies
// out, base policies set outside Terraform are not shown as a change and survive an
// update of the policy. Writing [] takes them over and removes them.
func TestAccPolicyStoreUnmanagedBasePoliciesAreKept(t *testing.T) {
	backend := newFakeBasePolicyBackend()
	base := policyStoreFixture("base_a", "base-a", "")
	unmanaged := base + policyStoreFixture("app", "app", "")

	testAccPolicyStore(t, backend,
		resource.TestStep{Config: unmanaged},
		// A base is added outside Terraform: not a change.
		resource.TestStep{
			PreConfig:        func() { backend.setBases("app", "base-a") },
			Config:           unmanaged,
			ConfigPlanChecks: expectEmptyPlan(),
		},
		// An update of something else leaves the base in place.
		resource.TestStep{
			Config:           base + policyStoreFixtureWithEndpoint("app", "app", "api.github.com:443", ""),
			ConfigPlanChecks: expectUpdate(policyStoreAppAddress),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckNoResourceAttr(policyStoreAppAddress, "base_policies.#"),
				backend.checkBasesNotSent("app"),
				backend.checkStoredBases("app", "base-a"),
			),
		},
		// [] in the config removes it.
		resource.TestStep{
			Config:           base + policyStoreFixtureWithEndpoint("app", "app", "api.github.com:443", "[]"),
			ConfigPlanChecks: expectUpdate(policyStoreAppAddress),
			Check: resource.ComposeAggregateTestCheckFunc(
				backend.checkSentBases("app", "[]"),
				backend.checkStoredBases("app"),
			),
		},
	)
}

// TestAccPolicyStoreCreateOverExistingKeepsBasePolicies: a config without base_policies
// that creates a resource for a policy which already exists keeps that policy's bases.
func TestAccPolicyStoreCreateOverExistingKeepsBasePolicies(t *testing.T) {
	backend := newFakeBasePolicyBackend()
	backend.put(fakeStoredPolicy{Owner: "step-terraform-tests", PolicyName: "base-a", EgressPolicy: "block", AllowedEndpoints: []string{"github.com:443"}})
	backend.put(fakeStoredPolicy{Owner: "step-terraform-tests", PolicyName: "app", EgressPolicy: "block", AllowedEndpoints: []string{"github.com:443"}, BasePolicies: []string{"base-a"}})
	config := policyStoreFixture("app", "app", "")

	testAccPolicyStore(t, backend,
		resource.TestStep{
			Config: config,
			Check: resource.ComposeAggregateTestCheckFunc(
				backend.checkBasesNotSent("app"),
				backend.checkStoredBases("app", "base-a"),
			),
		},
		resource.TestStep{Config: config, ConfigPlanChecks: expectEmptyPlan()},
	)
}

// TestAccPolicyStoreBasePoliciesLifecycle walks create with a base, add, change and remove.
// The fake refuses a base that does not exist and the delete of a base that is in use, so
// the test also proves that the resource reference orders creates and deletes correctly.
func TestAccPolicyStoreBasePoliciesLifecycle(t *testing.T) {
	backend := newFakeBasePolicyBackend()
	bases := policyStoreFixture("base_a", "base-a", "") + policyStoreFixture("base_b", "base-b", "")

	oneBase := bases + policyStoreFixture("app", "app", "["+policyStoreBaseA+"]")
	// Written in the opposite order to the sorted one the provider sends.
	twoBases := bases + policyStoreFixture("app", "app", "["+policyStoreBaseB+", "+policyStoreBaseA+"]")
	otherBase := bases + policyStoreFixture("app", "app", "["+policyStoreBaseB+"]")
	noBases := bases + policyStoreFixture("app", "app", "")

	testAccPolicyStore(t, backend,
		// Create with a base.
		resource.TestStep{
			Config: oneBase,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(policyStoreAppAddress, "base_policies.#", "1"),
				resource.TestCheckTypeSetElemAttr(policyStoreAppAddress, "base_policies.*", "base-a"),
				backend.checkSentBases("app", `["base-a"]`),
				backend.checkStoredBases("app", "base-a"),
				backend.checkBasesNotSent("base-a"),
			),
		},
		resource.TestStep{Config: oneBase, ConfigPlanChecks: expectEmptyPlan()},
		resource.TestStep{
			ResourceName:      policyStoreAppAddress,
			ImportState:       true,
			ImportStateVerify: true,
			ImportStateId:     "step-terraform-tests:::app",
		},
		// Add a second base.
		resource.TestStep{
			Config:           twoBases,
			ConfigPlanChecks: expectUpdate(policyStoreAppAddress),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(policyStoreAppAddress, "base_policies.#", "2"),
				backend.checkStoredBases("app", "base-a", "base-b"),
			),
		},
		resource.TestStep{Config: twoBases, ConfigPlanChecks: expectEmptyPlan()},
		// Change to a different base.
		resource.TestStep{
			Config:           otherBase,
			ConfigPlanChecks: expectUpdate(policyStoreAppAddress),
			Check:            backend.checkStoredBases("app", "base-b"),
		},
		// Removing the attribute from a config that had it clears the bases in the backend:
		// Terraform managed the set, so dropping the line must not leave them behind.
		resource.TestStep{
			Config:           noBases,
			ConfigPlanChecks: expectUpdate(policyStoreAppAddress),
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckNoResourceAttr(policyStoreAppAddress, "base_policies.#"),
				backend.checkSentBases("app", "[]"),
				backend.checkStoredBases("app"),
			),
		},
		resource.TestStep{Config: noBases, ConfigPlanChecks: expectEmptyPlan()},
	)
}

// TestAccPolicyStoreBasePoliciesDrift: bases changed outside Terraform show up in the plan
// and the next apply puts the configured set back.
func TestAccPolicyStoreBasePoliciesDrift(t *testing.T) {
	backend := newFakeBasePolicyBackend()
	bases := policyStoreFixture("base_a", "base-a", "") + policyStoreFixture("base_b", "base-b", "")
	withBase := bases + policyStoreFixture("app", "app", "["+policyStoreBaseA+"]")
	withoutBase := bases + policyStoreFixture("app", "app", "")

	testAccPolicyStore(t, backend,
		resource.TestStep{Config: withBase},
		// Base removed outside Terraform.
		resource.TestStep{
			PreConfig:        func() { backend.setBases("app") },
			Config:           withBase,
			ConfigPlanChecks: expectUpdate(policyStoreAppAddress),
			Check:            backend.checkStoredBases("app", "base-a"),
		},
		// Base swapped outside Terraform.
		resource.TestStep{
			PreConfig:        func() { backend.setBases("app", "base-b") },
			Config:           withBase,
			ConfigPlanChecks: expectUpdate(policyStoreAppAddress),
			Check:            backend.checkStoredBases("app", "base-a"),
		},
		// Only the order changed outside Terraform: not a difference.
		resource.TestStep{Config: bases + policyStoreFixture("app", "app", "["+policyStoreBaseA+", "+policyStoreBaseB+"]")},
		resource.TestStep{
			PreConfig:        func() { backend.setBases("app", "base-b", "base-a") },
			Config:           bases + policyStoreFixture("app", "app", "["+policyStoreBaseA+", "+policyStoreBaseB+"]"),
			ConfigPlanChecks: expectEmptyPlan(),
		},
		// Base added outside Terraform to a policy whose config says there are none.
		resource.TestStep{Config: bases + policyStoreFixture("app", "app", "[]")},
		resource.TestStep{
			PreConfig:        func() { backend.setBases("app", "base-b") },
			Config:           bases + policyStoreFixture("app", "app", "[]"),
			ConfigPlanChecks: expectUpdate(policyStoreAppAddress),
			Check:            backend.checkStoredBases("app"),
		},
		// With the attribute removed from the config the same outside change is not drift.
		resource.TestStep{Config: withoutBase},
		resource.TestStep{
			PreConfig:        func() { backend.setBases("app", "base-b") },
			Config:           withoutBase,
			ConfigPlanChecks: expectEmptyPlan(),
			Check:            backend.checkStoredBases("app", "base-b"),
		},
		// Clear it again so the destroy can delete base-b.
		resource.TestStep{
			PreConfig: func() { backend.setBases("app") },
			Config:    withoutBase,
		},
	)
}

// TestAccPolicyStoreDuplicateBasePolicies: Terraform collapses a repeated name when it
// builds the set, so the API (which rejects duplicates) is sent the name once.
func TestAccPolicyStoreDuplicateBasePolicies(t *testing.T) {
	backend := newFakeBasePolicyBackend()
	config := policyStoreFixture("base_a", "base-a", "") +
		policyStoreFixture("app", "app", "["+policyStoreBaseA+", "+policyStoreBaseA+"]")

	testAccPolicyStore(t, backend,
		resource.TestStep{
			Config: config,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr(policyStoreAppAddress, "base_policies.#", "1"),
				backend.checkSentBases("app", `["base-a"]`),
			),
		},
		resource.TestStep{Config: config, ConfigPlanChecks: expectEmptyPlan()},
	)
}

// TestAccPolicyStoreDenyListBase: a deny-list base works for a policy that sets
// denied_endpoints itself. Without it allowed_endpoints takes its default, which makes the
// policy an allow list, and the API refuses the base.
func TestAccPolicyStoreDenyListBase(t *testing.T) {
	denyPolicy := func(label, policyName, endpoint, basePolicies string) string {
		attribute := ""
		if basePolicies != "" {
			attribute = "\n  base_policies    = " + basePolicies
		}
		return fmt.Sprintf(`
resource "stepsecurity_github_policy_store" %q {
  owner            = "step-terraform-tests"
  policy_name      = %q
  egress_policy    = "block"
  denied_endpoints = [%q]%s
}
`, label, policyName, endpoint, attribute)
	}
	base := denyPolicy("base_a", "base-a", "evil.example.com", "")

	t.Run("policy_with_denied_endpoints", func(t *testing.T) {
		backend := newFakeBasePolicyBackend()
		config := base + denyPolicy("app", "app", "worse.example.com", "["+policyStoreBaseA+"]")
		testAccPolicyStore(t, backend,
			resource.TestStep{Config: config, Check: backend.checkStoredBases("app", "base-a")},
			resource.TestStep{Config: config, ConfigPlanChecks: expectEmptyPlan()},
		)
	})

	t.Run("policy_without_denied_endpoints", func(t *testing.T) {
		testAccPolicyStore(t, newFakeBasePolicyBackend(),
			resource.TestStep{Config: base},
			resource.TestStep{
				Config:      base + policyStoreFixture("app", "app", "["+policyStoreBaseA+"]"),
				ExpectError: terraformErrorPattern(`(HTTP 400): base policy "base-a" is a deny list and cannot be used by a policy that is an allow list`),
			},
			resource.TestStep{Config: base},
		)
	})
}

// TestAccPolicyStoreRemoveBaseAndReferenceTogether pins what the docs describe: when a
// base policy and the reference to it are dropped in one apply, Terraform deletes the base
// before it updates the policy that used it, and the API refuses. Nothing is changed.
// Removing the reference in one apply and the base in the next works.
func TestAccPolicyStoreRemoveBaseAndReferenceTogether(t *testing.T) {
	backend := newFakeBasePolicyBackend()
	base := policyStoreFixture("base_a", "base-a", "")

	testAccPolicyStore(t, backend,
		resource.TestStep{Config: base + policyStoreFixture("app", "app", "["+policyStoreBaseA+"]")},
		resource.TestStep{
			Config:      policyStoreFixture("app", "app", ""),
			ExpectError: terraformErrorPattern(`(HTTP 409): policy "base-a" is used as a base policy and cannot be deleted (used by: "app"). Remove it from base_policies of the listed policies first, in a separate apply.`),
		},
		resource.TestStep{
			Config: base + policyStoreFixture("app", "app", ""),
			Check:  backend.checkStoredBases("app"),
		},
		resource.TestStep{
			Config: policyStoreFixture("app", "app", ""),
			Check: func(*terraform.State) error {
				if _, exists := backend.bases("base-a"); exists {
					return fmt.Errorf("base-a is still in the backend")
				}
				return nil
			},
		},
	)
}

// TestAccPolicyStoreValidation covers what the provider can check before calling the API.
func TestAccPolicyStoreValidation(t *testing.T) {
	testCases := map[string]struct {
		basePolicies string
		expected     string
	}{
		"more_than_three": {basePolicies: `["a", "b", "c", "d"]`, expected: "at most 3 elements"},
		"empty_name":      {basePolicies: `["a", ""]`, expected: "must not be empty"},
		"itself":          {basePolicies: `["app"]`, expected: `Policy "app" cannot name itself as a base.`},
		"null_name":       {basePolicies: `["a", null]`, expected: "base_policies cannot contain null"},
	}

	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			testAccPolicyStore(t, newFakeBasePolicyBackend(), resource.TestStep{
				Config:      policyStoreFixture("app", "app", tc.basePolicies),
				PlanOnly:    true,
				ExpectError: terraformErrorPattern(tc.expected),
			})
		})
	}
}

// TestAccPolicyStoreBackendRejectionsAreReadable: the rules only the API can check come
// back as its own sentence in the Terraform error.
func TestAccPolicyStoreBackendRejectionsAreReadable(t *testing.T) {
	t.Run("save_with_unknown_base", func(t *testing.T) {
		testAccPolicyStore(t, newFakeBasePolicyBackend(), resource.TestStep{
			Config:      policyStoreFixture("app", "app", `["missing"]`),
			ExpectError: terraformErrorPattern(`The StepSecurity API rejected the request (HTTP 400): base policy "missing" does not exist`),
		})
	})

	t.Run("save_with_base_of_other_list_type", func(t *testing.T) {
		backend := newFakeBasePolicyBackend()
		backend.put(fakeStoredPolicy{Owner: "step-terraform-tests", PolicyName: "deny-base", EgressPolicy: "block", DeniedEndpoints: []string{"evil.example.com"}})
		testAccPolicyStore(t, backend, resource.TestStep{
			Config:      policyStoreFixture("app", "app", `["deny-base"]`),
			ExpectError: terraformErrorPattern(`(HTTP 400): base policy "deny-base" is a deny list and cannot be used by a policy that is an allow list`),
		})
	})

	t.Run("delete_of_base_in_use", func(t *testing.T) {
		backend := newFakeBasePolicyBackend()
		config := policyStoreFixture("base_a", "base-a", "")
		testAccPolicyStore(t, backend,
			resource.TestStep{Config: config},
			// A policy outside Terraform starts using base-a.
			resource.TestStep{
				PreConfig: func() {
					backend.put(fakeStoredPolicy{Owner: "step-terraform-tests", PolicyName: "console-made", EgressPolicy: "block", BasePolicies: []string{"base-a"}})
				},
				Config:      config,
				Destroy:     true,
				ExpectError: terraformErrorPattern(`The StepSecurity API rejected the request (HTTP 409): policy "base-a" is used as a base policy and cannot be deleted (used by: "console-made"). Remove it from base_policies of the listed policies first, in a separate apply.`),
			},
			// Let the test's own cleanup delete base-a.
			resource.TestStep{
				PreConfig: func() { backend.remove("console-made") },
				Config:    config,
			},
		)
	})
}

// The tests below run against an API from before base policies: it ignores base_policies
// on save and never returns it. The provider has to say so instead of reporting success.

const basePoliciesNotStored = `The StepSecurity API did not store base_policies (planned: ["base-a"], stored: []). This StepSecurity backend may not support base policies yet.`

func TestAccPolicyStoreOldBackendWithoutBasePolicies(t *testing.T) {
	testCases := map[string]string{
		"attribute_omitted": "",
		"empty_list":        "[]",
	}
	for name, basePolicies := range testCases {
		t.Run(name, func(t *testing.T) {
			backend := newFakeBasePolicyBackend()
			backend.withoutBasePolicies = true
			config := policyStoreFixture("app", "app", basePolicies)
			testAccPolicyStore(t, backend,
				resource.TestStep{Config: config},
				resource.TestStep{Config: config, ConfigPlanChecks: expectEmptyPlan()},
			)
		})
	}
}

// TestAccPolicyStoreOldBackendCreateWithBases: the create fails with a clear error, and a
// later apply never deletes the policy to recreate it.
func TestAccPolicyStoreOldBackendCreateWithBases(t *testing.T) {
	backend := newFakeBasePolicyBackend()
	backend.withoutBasePolicies = true
	base := policyStoreFixture("base_a", "base-a", "")
	withBase := base + policyStoreFixture("app", "app", "["+policyStoreBaseA+"]")
	withoutBase := base + policyStoreFixture("app", "app", "")

	noDeleteOfApp := func(*terraform.State) error {
		if n := backend.deleteCalls("app"); n != 0 {
			return fmt.Errorf("policy app was deleted %d time(s)", n)
		}
		return nil
	}

	testAccPolicyStore(t, backend,
		resource.TestStep{Config: withBase, ExpectError: terraformErrorPattern(basePoliciesNotStored)},
		// Applying again fails the same way and does not replace the policy.
		resource.TestStep{
			Config: withBase,
			ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
				plancheck.ExpectResourceAction(policyStoreAppAddress, plancheck.ResourceActionCreate),
			}},
			ExpectError: terraformErrorPattern(basePoliciesNotStored),
		},
		// Without the bases the same policy applies cleanly.
		resource.TestStep{
			Config: withoutBase,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckNoResourceAttr(policyStoreAppAddress, "base_policies.#"),
				noDeleteOfApp,
			),
		},
		resource.TestStep{Config: withoutBase, ConfigPlanChecks: expectEmptyPlan()},
	)
}

// TestAccPolicyStoreOldBackendUpdateAddingBases: the update fails with a clear error and
// state keeps what it had (no base_policies), so the change stays pending instead of being
// recorded as done.
func TestAccPolicyStoreOldBackendUpdateAddingBases(t *testing.T) {
	backend := newFakeBasePolicyBackend()
	backend.withoutBasePolicies = true
	base := policyStoreFixture("base_a", "base-a", "")
	withBase := base + policyStoreFixture("app", "app", "["+policyStoreBaseA+"]")
	withoutBase := base + policyStoreFixture("app", "app", "")

	testAccPolicyStore(t, backend,
		resource.TestStep{Config: withoutBase},
		resource.TestStep{
			Config:           withBase,
			ConfigPlanChecks: expectUpdate(policyStoreAppAddress),
			ExpectError:      terraformErrorPattern(basePoliciesNotStored),
		},
		// Still pending: the same update is planned again.
		resource.TestStep{
			Config:           withBase,
			ConfigPlanChecks: expectUpdate(policyStoreAppAddress),
			ExpectError:      terraformErrorPattern(basePoliciesNotStored),
		},
		// State has no bases, so the config without bases is not a change.
		resource.TestStep{Config: withoutBase, ConfigPlanChecks: expectEmptyPlan()},
	)
}
