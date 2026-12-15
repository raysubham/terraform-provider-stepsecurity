package provider

import (
	"context"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/setvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

// The policy store `secure_registry` block uses the keys of the Harden-Runner
// `secure-registry` workflow input. The provider manages the same subset the
// console's form edits: on/off, the ecosystems covered, and under
// `ecosystem-defaults` the cooldown, typosquatting, compromised package and
// block list settings. Anything else in a stored block (set through the
// console's YAML editor) is kept as it is on every save, never dropped.
const (
	srKeyEnabled            = "enabled"
	srKeyEcosystems         = "ecosystems"
	srKeyDefaults           = "ecosystem-defaults"
	srKeyCooldown           = "cooldown"
	srKeyDays               = "days"
	srKeyExemptions         = "exemptions"
	srKeyTyposquatting      = "typosquatting"
	srKeyCompromised        = "compromised"
	srKeyBlockList          = "block-list"
	srKeySchemaVersion      = "schema-version"
	srKeyInherit            = "inherit"
	srKeyAllowWorkflowRelax = "allow-workflow-relax"

	// srAllEcosystems is how the provider writes "every ecosystem"; the API
	// spells it `all`.
	srAllEcosystems    = "*"
	srAPIAllEcosystems = "all"

	srMaxCooldownDays = 30
	srMaxListEntries  = 100
	srMaxEntryLen     = 256
)

// srPolicyEcosystems are the ecosystems a policy can name, as the console
// offers them. Pipelines support npm only so far.
var srPolicyEcosystems = []string{"npm"}

type policySecureRegistryModel struct {
	Enabled             types.Bool  `tfsdk:"enabled"`
	Ecosystems          types.Set   `tfsdk:"ecosystems"`
	CooldownDays        types.Int64 `tfsdk:"cooldown_days"`
	CooldownExemptions  types.Set   `tfsdk:"cooldown_exemptions"`
	Typosquatting       types.Bool  `tfsdk:"typosquatting"`
	CompromisedPackages types.Bool  `tfsdk:"compromised_packages"`
	BlockList           types.Bool  `tfsdk:"block_list"`
	BlockListPatterns   types.Set   `tfsdk:"block_list_patterns"`
}

func policySecureRegistryAttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"enabled":              types.BoolType,
		"ecosystems":           types.SetType{ElemType: types.StringType},
		"cooldown_days":        types.Int64Type,
		"cooldown_exemptions":  types.SetType{ElemType: types.StringType},
		"typosquatting":        types.BoolType,
		"compromised_packages": types.BoolType,
		"block_list":           types.BoolType,
		"block_list_patterns":  types.SetType{ElemType: types.StringType},
	}
}

func srPatternSetValidators() []validator.Set {
	return []validator.Set{
		setvalidator.SizeBetween(1, srMaxListEntries),
		setvalidator.ValueStringsAre(stringvalidator.LengthBetween(1, srMaxEntryLen)),
	}
}

func policySecureRegistrySchema() schema.SingleNestedAttribute {
	return schema.SingleNestedAttribute{
		Optional: true,
		Description: "Turns StepSecurity Secure Registry on for the workflows this policy is attached to. " +
			"Every setting left out uses the tenant's Secure Registry policy, and a control that is off " +
			"(or was never saved) in the tenant policy is off for these workflows too. Leaving this block " +
			"out of the configuration leaves any block saved outside Terraform untouched; removing it after " +
			"Terraform managed it deletes it.",
		Attributes: map[string]schema.Attribute{
			"enabled": schema.BoolAttribute{
				Required:    true,
				Description: "Whether Secure Registry is on for the attached workflows. When false the settings are kept but not applied.",
			},
			"ecosystems": schema.SetAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Computed:    true,
				Default:     setdefault.StaticValue(types.SetValueMust(types.StringType, []attr.Value{types.StringValue(srAllEcosystems)})),
				Description: `Ecosystems routed through Secure Registry. ["*"] (the default) covers every ecosystem, ` +
					"including ones supported later. Otherwise list them; supported: " + fmt.Sprint(srPolicyEcosystems) + ".",
				Validators: []validator.Set{
					setvalidator.SizeAtLeast(1),
					setvalidator.ValueStringsAre(stringvalidator.OneOf(append([]string{srAllEcosystems}, srPolicyEcosystems...)...)),
				},
			},
			"cooldown_days": schema.Int64Attribute{
				Optional:    true,
				Description: "Days a new package version must age before it can be installed, 0 to 30. 0 turns cooldown off. Unset uses the tenant's cooldown.",
				Validators:  []validator.Int64{int64validator.Between(0, srMaxCooldownDays)},
			},
			"cooldown_exemptions": schema.SetAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Description: "Packages exempt from cooldown, as name@version, name@* or @scope/* patterns. Replaces the tenant's exemption list; unset uses the tenant's list.",
				Validators:  srPatternSetValidators(),
			},
			"typosquatting": schema.BoolAttribute{
				Optional:    true,
				Description: "Block packages that look like typosquats of popular packages. Unset uses the tenant's setting.",
			},
			"compromised_packages": schema.BoolAttribute{
				Optional:    true,
				Description: "Block known compromised packages. Unset uses the tenant's setting.",
			},
			"block_list": schema.BoolAttribute{
				Optional: true,
				Description: "Block packages matching a block list. Unset uses the tenant's setting. When true without " +
					"block_list_patterns, the tenant's saved patterns are used, even if the tenant's block list is off.",
			},
			"block_list_patterns": schema.SetAttribute{
				ElementType: types.StringType,
				Optional:    true,
				Description: "name@version or name@* patterns to block. Requires block_list = true and replaces the tenant's patterns.",
				Validators:  srPatternSetValidators(),
			},
		},
	}
}

// validatePolicySecureRegistry checks what the attribute validators cannot:
// `*` alone in ecosystems, and patterns only with the block list on. Unknown
// values are skipped; they are checked once known.
func validatePolicySecureRegistry(ctx context.Context, obj types.Object) diag.Diagnostics {
	var diags diag.Diagnostics
	if obj.IsNull() || obj.IsUnknown() {
		return diags
	}
	var m policySecureRegistryModel
	diags.Append(obj.As(ctx, &m, basetypes.ObjectAsOptions{UnhandledNullAsEmpty: true, UnhandledUnknownAsEmpty: true})...)
	if diags.HasError() {
		return diags
	}
	root := path.Root("secure_registry")

	// Only a fully known set is checked: an unknown element may turn out to
	// be "*" itself, which the set then holds once.
	if eco := knownSetStrings(m.Ecosystems); len(eco) > 1 && slices.Contains(eco, srAllEcosystems) {
		diags.AddAttributeError(root.AtName("ecosystems"), "Invalid ecosystems",
			`"*" covers every ecosystem and cannot be combined with named ecosystems.`)
	}

	// An unknown pattern set may turn out to be null, so only a known one is
	// checked.
	if !m.BlockListPatterns.IsNull() && !m.BlockListPatterns.IsUnknown() && !m.BlockList.IsUnknown() && !m.BlockList.ValueBool() {
		diags.AddAttributeError(root.AtName("block_list_patterns"), "block_list_patterns needs block_list = true",
			"Patterns only apply when the block list is on. Set block_list = true, or remove block_list_patterns.")
	}
	return diags
}

// policySecureRegistryValues are the managed settings of a block. A nil
// pointer or slice is a setting left out, so the tenant's applies.
type policySecureRegistryValues struct {
	Enabled bool
	// Ecosystems is nil for every ecosystem.
	Ecosystems         []string
	CooldownDays       *int64
	CooldownExemptions []string
	Typosquatting      *bool
	Compromised        *bool
	BlockList          *bool
	BlockListPatterns  []string
}

func policySecureRegistryValuesFromModel(ctx context.Context, obj types.Object) (policySecureRegistryValues, diag.Diagnostics) {
	var v policySecureRegistryValues
	var m policySecureRegistryModel
	diags := obj.As(ctx, &m, basetypes.ObjectAsOptions{})
	if diags.HasError() {
		return v, diags
	}
	v.Enabled = m.Enabled.ValueBool()
	if eco := srSetStrings(m.Ecosystems); eco != nil && !slices.Contains(eco, srAllEcosystems) {
		v.Ecosystems = eco
	}
	if !m.CooldownDays.IsNull() && !m.CooldownDays.IsUnknown() {
		v.CooldownDays = new(m.CooldownDays.ValueInt64())
	}
	v.CooldownExemptions = srSetStrings(m.CooldownExemptions)
	v.Typosquatting = boolPtr(m.Typosquatting)
	v.Compromised = boolPtr(m.CompromisedPackages)
	v.BlockList = boolPtr(m.BlockList)
	v.BlockListPatterns = srSetStrings(m.BlockListPatterns)
	return v, diags
}

func (v policySecureRegistryValues) toObject() types.Object {
	ecosystems := v.Ecosystems
	if ecosystems == nil {
		ecosystems = []string{srAllEcosystems}
	}
	obj, _ := types.ObjectValue(policySecureRegistryAttrTypes(), map[string]attr.Value{
		"enabled":              types.BoolValue(v.Enabled),
		"ecosystems":           stringSetValue(ecosystems),
		"cooldown_days":        types.Int64PointerValue(v.CooldownDays),
		"cooldown_exemptions":  stringSetValue(v.CooldownExemptions),
		"typosquatting":        types.BoolPointerValue(v.Typosquatting),
		"compromised_packages": types.BoolPointerValue(v.Compromised),
		"block_list":           types.BoolPointerValue(v.BlockList),
		"block_list_patterns":  stringSetValue(v.BlockListPatterns),
	})
	return obj
}

// splitPolicySecureRegistryBlock reads the managed settings out of a stored
// block. rest is the block without the values the provider represents: keys
// it does not manage, and managed keys holding a value it cannot show (such as
// an empty list, which replaces a tenant list with nothing). rest is kept on
// save, so a block edited outside Terraform loses nothing.
func splitPolicySecureRegistryBlock(block map[string]any) (v policySecureRegistryValues, rest map[string]any) {
	rest = deepCopyMap(block)
	if rest == nil {
		return v, nil
	}

	if b, ok := rest[srKeyEnabled].(bool); ok {
		v.Enabled = b
		delete(rest, srKeyEnabled)
	}
	switch eco := rest[srKeyEcosystems].(type) {
	case nil:
		delete(rest, srKeyEcosystems)
	case string:
		if eco == srAPIAllEcosystems {
			delete(rest, srKeyEcosystems)
		}
	case []any:
		if list, ok := nonEmptyStrings(eco); ok {
			v.Ecosystems = list
			delete(rest, srKeyEcosystems)
		}
	}

	defaults, ok := rest[srKeyDefaults].(map[string]any)
	if !ok {
		return v, rest
	}
	if cooldown, ok := defaults[srKeyCooldown].(map[string]any); ok {
		if days, ok := wholeNumber(cooldown[srKeyDays]); ok && days >= 0 && days <= srMaxCooldownDays {
			v.CooldownDays = new(days)
			delete(cooldown, srKeyDays)
		}
		if list, ok := cooldown[srKeyExemptions].([]any); ok {
			if exemptions, ok := nonEmptyStrings(list); ok {
				v.CooldownExemptions = exemptions
				delete(cooldown, srKeyExemptions)
			}
		}
		if len(cooldown) == 0 {
			delete(defaults, srKeyCooldown)
		}
	}
	if b, ok := defaults[srKeyTyposquatting].(bool); ok {
		v.Typosquatting = new(b)
		delete(defaults, srKeyTyposquatting)
	}
	if b, ok := defaults[srKeyCompromised].(bool); ok {
		v.Compromised = new(b)
		delete(defaults, srKeyCompromised)
	}
	switch bl := defaults[srKeyBlockList].(type) {
	case bool:
		v.BlockList = new(bl)
		delete(defaults, srKeyBlockList)
	case []any:
		if patterns, ok := nonEmptyStrings(bl); ok {
			v.BlockList = new(true)
			v.BlockListPatterns = patterns
			delete(defaults, srKeyBlockList)
		}
	}
	if len(defaults) == 0 {
		delete(rest, srKeyDefaults)
	}
	return v, rest
}

// buildPolicySecureRegistryBlock writes the managed settings over rest, the
// part of the stored block the provider does not represent. Lists are sorted
// so a block Terraform saved compares equal to the next save, which the API
// then skips. schema-version is left to the API, which stamps it.
func buildPolicySecureRegistryBlock(v policySecureRegistryValues, rest map[string]any) map[string]any {
	block := deepCopyMap(rest)
	if block == nil {
		block = map[string]any{}
	}
	block[srKeyEnabled] = v.Enabled
	if v.Ecosystems == nil {
		block[srKeyEcosystems] = srAPIAllEcosystems
	} else {
		block[srKeyEcosystems] = sortedCopy(v.Ecosystems)
	}

	defaults := func() map[string]any {
		d, ok := block[srKeyDefaults].(map[string]any)
		if !ok {
			d = map[string]any{}
			block[srKeyDefaults] = d
		}
		return d
	}
	if v.CooldownDays != nil || v.CooldownExemptions != nil {
		d := defaults()
		cooldown, ok := d[srKeyCooldown].(map[string]any)
		if !ok {
			cooldown = map[string]any{}
			d[srKeyCooldown] = cooldown
		}
		if v.CooldownDays != nil {
			cooldown[srKeyDays] = *v.CooldownDays
		}
		if v.CooldownExemptions != nil {
			cooldown[srKeyExemptions] = sortedCopy(v.CooldownExemptions)
		}
	}
	if v.Typosquatting != nil {
		defaults()[srKeyTyposquatting] = *v.Typosquatting
	}
	if v.Compromised != nil {
		defaults()[srKeyCompromised] = *v.Compromised
	}
	if v.BlockList != nil {
		if *v.BlockList && len(v.BlockListPatterns) > 0 {
			defaults()[srKeyBlockList] = sortedCopy(v.BlockListPatterns)
		} else {
			defaults()[srKeyBlockList] = *v.BlockList
		}
	}
	return block
}

// unmanagedSecureRegistryPaths lists the settings in rest that change what a
// pipeline gets, as dotted paths. The schema version and the default values of
// inherit and allow-workflow-relax change nothing, so they are left out.
func unmanagedSecureRegistryPaths(rest map[string]any) []string {
	var out []string
	var walk func(prefix string, m map[string]any)
	walk = func(prefix string, m map[string]any) {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			if sub, ok := m[k].(map[string]any); ok && len(sub) > 0 {
				walk(p, sub)
				continue
			}
			out = append(out, p)
		}
	}
	top := map[string]any{}
	for k, val := range rest {
		switch {
		case k == srKeySchemaVersion:
		case k == srKeyInherit && val == "tenant":
		case k == srKeyAllowWorkflowRelax && val == false:
		default:
			top[k] = val
		}
	}
	walk("", top)
	return out
}

// secureRegistryReplacements describes each managed setting that differs
// between a stored block and the planned one, as "name: stored -> planned".
// A setting left out reads as "tenant setting".
func secureRegistryReplacements(stored, planned policySecureRegistryValues) []string {
	var out []string
	add := func(name, from, to string) {
		if from != to {
			out = append(out, fmt.Sprintf("%s: %s -> %s", name, from, to))
		}
	}
	ecosystems := func(list []string) string {
		if list == nil {
			return `["*"]`
		}
		return fmt.Sprintf("%q", sortedCopy(list))
	}
	list := func(l []string) string {
		if l == nil {
			return "tenant setting"
		}
		return fmt.Sprintf("%q", sortedCopy(l))
	}
	boolean := func(b *bool) string {
		if b == nil {
			return "tenant setting"
		}
		return fmt.Sprint(*b)
	}
	days := "tenant setting"
	if stored.CooldownDays != nil {
		days = fmt.Sprint(*stored.CooldownDays)
	}
	plannedDays := "tenant setting"
	if planned.CooldownDays != nil {
		plannedDays = fmt.Sprint(*planned.CooldownDays)
	}

	add("enabled", fmt.Sprint(stored.Enabled), fmt.Sprint(planned.Enabled))
	add("ecosystems", ecosystems(stored.Ecosystems), ecosystems(planned.Ecosystems))
	add("cooldown_days", days, plannedDays)
	add("cooldown_exemptions", list(stored.CooldownExemptions), list(planned.CooldownExemptions))
	add("typosquatting", boolean(stored.Typosquatting), boolean(planned.Typosquatting))
	add("compromised_packages", boolean(stored.Compromised), boolean(planned.Compromised))
	add("block_list", boolean(stored.BlockList), boolean(planned.BlockList))
	add("block_list_patterns", list(stored.BlockListPatterns), list(planned.BlockListPatterns))
	return out
}

func unmanagedSecureRegistryWarning(paths []string) (string, string) {
	return "Secure Registry settings not managed by Terraform",
		fmt.Sprintf("The policy's secure_registry block has settings this provider does not manage: %v. "+
			"They were set outside Terraform (for example in the console's YAML editor) and are kept as they are "+
			"on every apply. A setting for one ecosystem, such as npm.cooldown, overrides the same setting in this "+
			"resource for that ecosystem.", paths)
}

// knownSetStrings returns the set's strings, or nil when the set or any
// element is null or unknown.
func knownSetStrings(s types.Set) []string {
	if s.IsNull() || s.IsUnknown() {
		return nil
	}
	out := make([]string, 0, len(s.Elements()))
	for _, e := range s.Elements() {
		str, ok := e.(types.String)
		if !ok || str.IsNull() || str.IsUnknown() {
			return nil
		}
		out = append(out, str.ValueString())
	}
	return out
}

func srSetStrings(s types.Set) []string {
	if s.IsNull() || s.IsUnknown() {
		return nil
	}
	out := make([]string, 0, len(s.Elements()))
	for _, e := range s.Elements() {
		if str, ok := e.(types.String); ok && !str.IsNull() && !str.IsUnknown() {
			out = append(out, str.ValueString())
		}
	}
	return out
}

func stringSetValue(list []string) types.Set {
	if list == nil {
		return types.SetNull(types.StringType)
	}
	vals := make([]attr.Value, 0, len(list))
	for _, s := range list {
		vals = append(vals, types.StringValue(s))
	}
	return types.SetValueMust(types.StringType, vals)
}

func boolPtr(b types.Bool) *bool {
	if b.IsNull() || b.IsUnknown() {
		return nil
	}
	return new(b.ValueBool())
}

// nonEmptyStrings returns a stored list as sorted, de-duplicated strings, or
// false when it is empty or holds anything other than non-empty strings.
func nonEmptyStrings(list []any) ([]string, bool) {
	if len(list) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, ok := item.(string)
		if !ok || s == "" {
			return nil, false
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return slices.Compact(out), true
}

func wholeNumber(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if n == math.Trunc(n) && !math.IsInf(n, 0) {
			return int64(n), true
		}
	case int:
		return int64(n), true
	case int64:
		return n, true
	}
	return 0, false
}

func sortedCopy(list []string) []string {
	out := slices.Clone(list)
	sort.Strings(out)
	return out
}

func deepCopyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = deepCopyValue(v)
	}
	return out
}

func deepCopyValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return deepCopyMap(t)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = deepCopyValue(item)
		}
		return out
	default:
		return v
	}
}
