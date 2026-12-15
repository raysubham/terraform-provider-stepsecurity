package provider

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// decodeBlock decodes a block the way the client decodes a GET response, so
// numbers are float64 as they are in production.
func decodeBlock(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("bad fixture: %v", err)
	}
	return m
}

func encodeBlock(t *testing.T, m map[string]any) string {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return string(b)
}

func TestSplitPolicySecureRegistryBlock(t *testing.T) {
	cases := map[string]struct {
		block     string
		want      policySecureRegistryValues
		wantRest  string
		unmanaged []string
	}{
		"console tenant policy": {
			block:    `{"enabled":true,"schema-version":1}`,
			want:     policySecureRegistryValues{Enabled: true},
			wantRest: `{"schema-version":1}`,
		},
		"all ecosystems spelled out": {
			block:    `{"enabled":false,"ecosystems":"all","schema-version":1}`,
			want:     policySecureRegistryValues{},
			wantRest: `{"schema-version":1}`,
		},
		"every form setting": {
			block: `{"enabled":true,"ecosystems":["npm"],"schema-version":1,"ecosystem-defaults":{
				"cooldown":{"days":7,"exemptions":["left-pad@1.3.1","@acme/*"]},
				"typosquatting":false,"compromised":true,"block-list":["evil@*","bad@1.0.0"]}}`,
			want: policySecureRegistryValues{
				Enabled:            true,
				Ecosystems:         []string{"npm"},
				CooldownDays:       new(int64(7)),
				CooldownExemptions: []string{"@acme/*", "left-pad@1.3.1"},
				Typosquatting:      new(false),
				Compromised:        new(true),
				BlockList:          new(true),
				BlockListPatterns:  []string{"bad@1.0.0", "evil@*"},
			},
			wantRest: `{"schema-version":1}`,
		},
		"block list on with tenant patterns": {
			block:    `{"enabled":true,"ecosystem-defaults":{"block-list":true}}`,
			want:     policySecureRegistryValues{Enabled: true, BlockList: new(true)},
			wantRest: `{}`,
		},
		"neutral defaults are not reported": {
			block:    `{"enabled":true,"inherit":"tenant","allow-workflow-relax":false}`,
			want:     policySecureRegistryValues{Enabled: true},
			wantRest: `{"allow-workflow-relax":false,"inherit":"tenant"}`,
		},
		"yaml-only settings are kept and reported": {
			block: `{"enabled":true,"inherit":"none","allow-workflow-relax":true,
				"npm":{"lockfile-resolved":"omit"},
				"ecosystem-defaults":{"mode":"audit","typosquatting":true,"cooldown":{"days":3}}}`,
			want:      policySecureRegistryValues{Enabled: true, CooldownDays: new(int64(3)), Typosquatting: new(true)},
			wantRest:  `{"allow-workflow-relax":true,"ecosystem-defaults":{"mode":"audit"},"inherit":"none","npm":{"lockfile-resolved":"omit"}}`,
			unmanaged: []string{"allow-workflow-relax", "ecosystem-defaults.mode", "inherit", "npm.lockfile-resolved"},
		},
		"empty lists replace tenant lists and stay out of Terraform": {
			block:     `{"enabled":true,"ecosystem-defaults":{"cooldown":{"exemptions":[]},"block-list":[]}}`,
			want:      policySecureRegistryValues{Enabled: true},
			wantRest:  `{"ecosystem-defaults":{"block-list":[],"cooldown":{"exemptions":[]}}}`,
			unmanaged: []string{"ecosystem-defaults.block-list", "ecosystem-defaults.cooldown.exemptions"},
		},
		"ecosystems the provider does not offer are still shown": {
			block:    `{"enabled":true,"ecosystems":["pypi","npm"]}`,
			want:     policySecureRegistryValues{Enabled: true, Ecosystems: []string{"npm", "pypi"}},
			wantRest: `{}`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, rest := splitPolicySecureRegistryBlock(decodeBlock(t, tc.block))
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("values:\n got %+v\nwant %+v", got, tc.want)
			}
			if g, w := encodeBlock(t, rest), encodeBlock(t, decodeBlock(t, tc.wantRest)); g != w {
				t.Errorf("rest:\n got %s\nwant %s", g, w)
			}
			if g := unmanagedSecureRegistryPaths(rest); !reflect.DeepEqual(g, tc.unmanaged) {
				t.Errorf("unmanaged: got %v, want %v", g, tc.unmanaged)
			}
		})
	}
}

func TestSplitPolicySecureRegistryBlockDoesNotChangeInput(t *testing.T) {
	raw := `{"enabled":true,"ecosystem-defaults":{"cooldown":{"days":2},"typosquatting":true}}`
	block := decodeBlock(t, raw)
	splitPolicySecureRegistryBlock(block)
	if got, want := encodeBlock(t, block), encodeBlock(t, decodeBlock(t, raw)); got != want {
		t.Fatalf("input changed: %s", got)
	}
}

func TestBuildPolicySecureRegistryBlock(t *testing.T) {
	cases := map[string]struct {
		values policySecureRegistryValues
		rest   string
		want   string
	}{
		"tenant policy for every ecosystem": {
			values: policySecureRegistryValues{Enabled: true},
			want:   `{"ecosystems":"all","enabled":true}`,
		},
		"every setting, lists sorted": {
			values: policySecureRegistryValues{
				Enabled:            true,
				Ecosystems:         []string{"npm"},
				CooldownDays:       new(int64(0)),
				CooldownExemptions: []string{"z@*", "@a/*"},
				Typosquatting:      new(true),
				Compromised:        new(false),
				BlockList:          new(true),
				BlockListPatterns:  []string{"y@1", "x@*"},
			},
			want: `{"ecosystem-defaults":{"block-list":["x@*","y@1"],"compromised":false,
				"cooldown":{"days":0,"exemptions":["@a/*","z@*"]},"typosquatting":true},
				"ecosystems":["npm"],"enabled":true}`,
		},
		"block list on without patterns keeps tenant patterns": {
			values: policySecureRegistryValues{Enabled: true, BlockList: new(true)},
			want:   `{"ecosystem-defaults":{"block-list":true},"ecosystems":"all","enabled":true}`,
		},
		"block list off": {
			values: policySecureRegistryValues{Enabled: true, BlockList: new(false)},
			want:   `{"ecosystem-defaults":{"block-list":false},"ecosystems":"all","enabled":true}`,
		},
		"settings outside Terraform are kept": {
			values: policySecureRegistryValues{Enabled: true, CooldownDays: new(int64(5))},
			rest:   `{"schema-version":1,"npm":{"lockfile-resolved":"omit"},"ecosystem-defaults":{"mode":"audit","cooldown":{"exemptions":[]}}}`,
			want: `{"ecosystem-defaults":{"cooldown":{"days":5,"exemptions":[]},"mode":"audit"},
				"ecosystems":"all","enabled":true,"npm":{"lockfile-resolved":"omit"},"schema-version":1}`,
		},
		"a Terraform value replaces an unrepresentable one": {
			values: policySecureRegistryValues{Enabled: true, CooldownExemptions: []string{"a@*"}},
			rest:   `{"ecosystem-defaults":{"cooldown":{"exemptions":[]}}}`,
			want:   `{"ecosystem-defaults":{"cooldown":{"exemptions":["a@*"]}},"ecosystems":"all","enabled":true}`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var rest map[string]any
			if tc.rest != "" {
				rest = decodeBlock(t, tc.rest)
			}
			got := encodeBlock(t, buildPolicySecureRegistryBlock(tc.values, rest))
			if want := encodeBlock(t, decodeBlock(t, tc.want)); got != want {
				t.Errorf("\n got %s\nwant %s", got, want)
			}
		})
	}
}

// TestPolicySecureRegistryRoundTrip: a block the provider saved reads back as
// the same values, and saving those values again produces the same JSON, so
// the API sees no change.
func TestPolicySecureRegistryRoundTrip(t *testing.T) {
	values := policySecureRegistryValues{
		Enabled:            true,
		Ecosystems:         []string{"npm"},
		CooldownDays:       new(int64(4)),
		CooldownExemptions: []string{"@a/*", "b@1"},
		Compromised:        new(true),
		BlockList:          new(true),
		BlockListPatterns:  []string{"c@*"},
	}
	saved := decodeBlock(t, encodeBlock(t, buildPolicySecureRegistryBlock(values, nil)))
	saved["schema-version"] = float64(1) // stamped by the API

	got, rest := splitPolicySecureRegistryBlock(saved)
	if !reflect.DeepEqual(got, values) {
		t.Fatalf("read back:\n got %+v\nwant %+v", got, values)
	}
	if again := encodeBlock(t, buildPolicySecureRegistryBlock(got, rest)); again != encodeBlock(t, saved) {
		t.Fatalf("second save differs:\n%s\n%s", again, encodeBlock(t, saved))
	}
}

func TestPolicySecureRegistryModelConversion(t *testing.T) {
	ctx := context.Background()
	cases := map[string]policySecureRegistryValues{
		"all ecosystems":  {Enabled: true},
		"named ecosystem": {Enabled: false, Ecosystems: []string{"npm"}, Typosquatting: new(false)},
		"lists and numbers": {
			Enabled: true, CooldownDays: new(int64(0)), CooldownExemptions: []string{"a@*"},
			BlockList: new(true), BlockListPatterns: []string{"b@*"},
		},
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			obj := want.toObject()
			if want.Ecosystems == nil {
				eco := obj.Attributes()["ecosystems"].(types.Set)
				if len(eco.Elements()) != 1 || eco.Elements()[0].(types.String).ValueString() != "*" {
					t.Fatalf(`all ecosystems should be ["*"], got %v`, eco)
				}
			}
			got, diags := policySecureRegistryValuesFromModel(ctx, obj)
			if diags.HasError() {
				t.Fatalf("diags: %v", diags)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

func srObject(t *testing.T, overrides map[string]attr.Value) types.Object {
	t.Helper()
	vals := map[string]attr.Value{
		"enabled":              types.BoolValue(true),
		"ecosystems":           stringSetValue([]string{"*"}),
		"cooldown_days":        types.Int64Null(),
		"cooldown_exemptions":  types.SetNull(types.StringType),
		"typosquatting":        types.BoolNull(),
		"compromised_packages": types.BoolNull(),
		"block_list":           types.BoolNull(),
		"block_list_patterns":  types.SetNull(types.StringType),
	}
	for k, v := range overrides {
		vals[k] = v
	}
	obj, diags := types.ObjectValue(policySecureRegistryAttrTypes(), vals)
	if diags.HasError() {
		t.Fatalf("object: %v", diags)
	}
	return obj
}

func TestValidatePolicySecureRegistry(t *testing.T) {
	ctx := context.Background()
	unknownSet := types.SetUnknown(types.StringType)
	cases := map[string]struct {
		obj     types.Object
		wantErr string
	}{
		"null block":    {obj: types.ObjectNull(policySecureRegistryAttrTypes())},
		"unknown block": {obj: types.ObjectUnknown(policySecureRegistryAttrTypes())},
		"defaults":      {obj: srObject(t, nil)},
		"star alone":    {obj: srObject(t, map[string]attr.Value{"ecosystems": stringSetValue([]string{"*"})})},
		"star with npm": {
			obj:     srObject(t, map[string]attr.Value{"ecosystems": stringSetValue([]string{"*", "npm"})}),
			wantErr: "Invalid ecosystems",
		},
		"star with an unknown element": {
			obj: srObject(t, map[string]attr.Value{"ecosystems": types.SetValueMust(types.StringType,
				[]attr.Value{types.StringValue("*"), types.StringUnknown()})}),
		},
		"unknown ecosystems": {obj: srObject(t, map[string]attr.Value{"ecosystems": unknownSet})},
		"patterns with block list on": {obj: srObject(t, map[string]attr.Value{
			"block_list": types.BoolValue(true), "block_list_patterns": stringSetValue([]string{"a@*"}),
		})},
		"patterns with block list off": {
			obj: srObject(t, map[string]attr.Value{
				"block_list": types.BoolValue(false), "block_list_patterns": stringSetValue([]string{"a@*"}),
			}),
			wantErr: "block_list_patterns needs block_list = true",
		},
		"patterns with block list unset": {
			obj:     srObject(t, map[string]attr.Value{"block_list_patterns": stringSetValue([]string{"a@*"})}),
			wantErr: "block_list_patterns needs block_list = true",
		},
		"patterns with unknown block list": {obj: srObject(t, map[string]attr.Value{
			"block_list": types.BoolUnknown(), "block_list_patterns": stringSetValue([]string{"a@*"}),
		})},
		"unknown patterns with block list off": {
			obj: srObject(t, map[string]attr.Value{
				"block_list": types.BoolValue(false), "block_list_patterns": unknownSet,
			}),
		},
		"everything unknown": {obj: srObject(t, map[string]attr.Value{
			"enabled": types.BoolUnknown(), "ecosystems": unknownSet, "cooldown_days": types.Int64Unknown(),
			"cooldown_exemptions": unknownSet, "typosquatting": types.BoolUnknown(),
			"compromised_packages": types.BoolUnknown(), "block_list": types.BoolUnknown(),
			"block_list_patterns": unknownSet,
		})},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			diags := validatePolicySecureRegistry(ctx, tc.obj)
			if tc.wantErr == "" {
				if diags.HasError() {
					t.Fatalf("unexpected error: %v", diags)
				}
				return
			}
			if !diags.HasError() || diags.Errors()[0].Summary() != tc.wantErr {
				t.Fatalf("want error %q, got %v", tc.wantErr, diags)
			}
		})
	}
}

func TestSecureRegistryReplacements(t *testing.T) {
	stored := policySecureRegistryValues{
		Enabled: true, Ecosystems: []string{"npm"}, CooldownDays: new(int64(3)),
		CooldownExemptions: []string{"@acme/*"}, Compromised: new(true),
	}
	planned := policySecureRegistryValues{
		Enabled: true, Ecosystems: []string{"npm"}, CooldownDays: new(int64(5)), Typosquatting: new(true),
	}
	want := []string{
		"cooldown_days: 3 -> 5",
		`cooldown_exemptions: ["@acme/*"] -> tenant setting`,
		"typosquatting: tenant setting -> true",
		"compromised_packages: true -> tenant setting",
	}
	if got := secureRegistryReplacements(stored, planned); !reflect.DeepEqual(got, want) {
		t.Fatalf("\n got %q\nwant %q", got, want)
	}
	if got := secureRegistryReplacements(planned, planned); got != nil {
		t.Fatalf("no differences should give nil, got %q", got)
	}
	if got := secureRegistryReplacements(policySecureRegistryValues{}, policySecureRegistryValues{Enabled: true}); !reflect.DeepEqual(got, []string{"enabled: false -> true"}) {
		t.Fatalf("got %q", got)
	}
}
