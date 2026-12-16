package provider

import (
	"context"
	"regexp"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	fwresource "github.com/hashicorp/terraform-plugin-framework/resource"
	resourceschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	resourcehelper "github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stepsecurityapi "github.com/step-security/terraform-provider-stepsecurity/internal/stepsecurity-api"
)

func TestCanonicalTerraformPattern(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in        string
		canonical string // "" when the pattern is invalid
	}{
		{"hashicorp/aws@5.*", "hashicorp/aws@5.*"},
		{"hashicorp/aws@*", "hashicorp/aws@*"},
		{"terraform-aws-modules/vpc/aws@5.1.0", "terraform-aws-modules/vpc/aws@5.1.0"},
		{"hashicorp/*@*", "hashicorp/*@*"},
		{"my_org/my-provider@1.0.0", "my_org/my-provider@1.0.0"},
		// Valid, but not canonical: the API would store the right-hand side.
		{"HashiCorp/AWS@5.*", "hashicorp/aws@5.*"},
		{"registry.terraform.io/hashicorp/aws@*", "hashicorp/aws@*"},
		{" hashicorp/aws@* ", "hashicorp/aws@*"},
		// Invalid.
		{"hashicorp/aws", ""},
		{"hashicorp/aws@", ""},
		{"@5.0.0", ""},
		{"aws@5.0.0", ""},
		{"a/b/c/d@1", ""},
		{"app.terraform.io/acme/vpc/aws@*", ""},
		{"terraform-aws-modules/iam/aws//modules/role@*", ""},
		{"hashicorp//aws@1", ""},
		{"hashicorp/aw?@1", ""},
		{"hashicorp/aws@1.?", ""},
		{"hashicorp/aws@1/2", ""},
		{"hashicorp/a.b@1", ""},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			got, err := canonicalTerraformPattern(tt.in)
			if tt.canonical == "" {
				assert.Error(t, err, "got %q", got)
				assert.Error(t, validateTerraformPattern(tt.in))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.canonical, got)
			if tt.in == tt.canonical {
				assert.NoError(t, validateTerraformPattern(tt.in))
			} else {
				err := validateTerraformPattern(tt.in)
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.canonical, "the error should name the canonical form")
			}
		})
	}
}

func tfStringSet(t *testing.T, values ...string) types.Set {
	t.Helper()
	vals := make([]attr.Value, len(values))
	for i, v := range values {
		vals[i] = types.StringValue(v)
	}
	set, d := types.SetValue(types.StringType, vals)
	require.False(t, d.HasError())
	return set
}

func nugetSettingsWith(template types.String) types.Object {
	return types.ObjectValueMust(nugetSettingsAttrTypes, map[string]attr.Value{"block_message_template": template})
}

func packagistSettingsWith(rewrite, keepSource, blockDev bool, exemptions types.Set) types.Object {
	return types.ObjectValueMust(packagistSettingsAttrTypes, map[string]attr.Value{
		"rewrite_dist_urls":      types.BoolValue(rewrite),
		"keep_source":            types.BoolValue(keepSource),
		"block_dev_versions":     types.BoolValue(blockDev),
		"dev_version_exemptions": exemptions,
	})
}

func TestSecureRegistryPolicyResource_ValidateConfig_TerraformPackagistNuGet(t *testing.T) {
	t.Parallel()

	cooldownWith := func(t *testing.T, exemptions types.Set, autoExempt types.Object) types.Object {
		obj, d := buildTestCooldownObjectWithAutoExempt(true, 7, exemptions, autoExempt)
		require.False(t, d.HasError())
		return obj
	}
	noAutoExempt := types.ObjectNull(autoExemptSecurityFixesAttrTypes)

	tests := []struct {
		name      string
		registry  string
		mutate    func(t *testing.T, m *secureRegistryPolicyResourceModel)
		wantError string // "" for no error
	}{
		{"terraform plain", "terraform", func(*testing.T, *secureRegistryPolicyResourceModel) {}, ""},
		{"packagist plain", "packagist", func(*testing.T, *secureRegistryPolicyResourceModel) {}, ""},
		{"terraform canonical patterns", "terraform", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.CooldownControl = cooldownWith(t, tfStringSet(t, "hashicorp/aws@*", "terraform-aws-modules/vpc/aws@5.*"), noAutoExempt)
			m.CustomBlockListControl = mustBuildTestCustomBlockListObject(t, true, []string{"hashicorp/*@*"})
			m.CompromisedPackagesControl = types.ObjectValueMust(compromisedPackagesControlAttrTypes, map[string]attr.Value{"enabled": types.BoolValue(true)})
		}, ""},
		{"terraform uppercase exemption", "terraform", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.CooldownControl = cooldownWith(t, tfStringSet(t, "HashiCorp/aws@*"), noAutoExempt)
		}, `write it as "hashicorp/aws@\*"`},
		{"terraform host-prefixed block pattern", "terraform", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.CustomBlockListControl = mustBuildTestCustomBlockListObject(t, true, []string{"registry.terraform.io/hashicorp/aws@4.*"})
		}, `write it as "hashicorp/aws@4.\*"`},
		{"terraform bare name", "terraform", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.CustomBlockListControl = mustBuildTestCustomBlockListObject(t, true, []string{"hashicorp/aws"})
		}, `expected <address>@<version>`},
		{"terraform other host", "terraform", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.CustomBlockListControl = mustBuildTestCustomBlockListObject(t, true, []string{"app.terraform.io/acme/vpc/aws@*"})
		}, `hostname app.terraform.io is not supported`},
		{"same pattern on npm is not checked", "npm", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.CustomBlockListControl = mustBuildTestCustomBlockListObject(t, true, []string{"HashiCorp"})
		}, ""},
		{"terraform unknown pattern defers", "terraform", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.CooldownControl = cooldownWith(t, types.SetUnknown(types.StringType), noAutoExempt)
		}, ""},
		{"terraform auto-exempt enabled", "terraform", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.CooldownControl = cooldownWith(t, types.SetNull(types.StringType),
				mustBuildTestAutoExemptObject(t, types.BoolValue(true), types.Float64Null(), types.StringValue("high")))
		}, `auto_exempt_security_fixes is not supported for registry "terraform"`},
		{"terraform auto-exempt disabled", "terraform", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.CooldownControl = cooldownWith(t, types.SetNull(types.StringType),
				mustBuildTestAutoExemptObject(t, types.BoolValue(false), types.Float64Null(), types.StringNull()))
		}, ""},
		{"terraform typosquatting", "terraform", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.TyposquattingControl = mustBuildTestTyposquattingObject(t, true)
		}, `typosquatting_control is not applicable`},
		{"terraform yanked", "terraform", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.CustomBlockListControl = blockListWith(t, nil, true)
		}, `block_yanked_versions is not applicable`},
		{"packagist typosquatting", "packagist", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.TyposquattingControl = mustBuildTestTyposquattingObject(t, true)
		}, `typosquatting_control is not applicable`},
		{"packagist_settings on packagist", "packagist", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.PackagistSettings = packagistSettingsWith(true, false, true, tfStringSet(t, "acme/*"))
		}, ""},
		{"packagist_settings on npm", "npm", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.PackagistSettings = packagistSettingsWith(true, false, false, types.SetNull(types.StringType))
		}, `packagist_settings is not applicable to registry "npm"`},
		{"packagist_settings unknown on npm defers", "npm", func(_ *testing.T, m *secureRegistryPolicyResourceModel) {
			m.PackagistSettings = types.ObjectUnknown(packagistSettingsAttrTypes)
		}, ""},
		{"nuget_settings on nuget", "nuget", func(_ *testing.T, m *secureRegistryPolicyResourceModel) {
			m.NuGetSettings = nugetSettingsWith(types.StringValue("Ask #security about {{package}}"))
		}, ""},
		{"nuget_settings on npm", "npm", func(_ *testing.T, m *secureRegistryPolicyResourceModel) {
			m.NuGetSettings = nugetSettingsWith(types.StringValue("x"))
		}, `nuget_settings is not applicable to registry "npm"`},
		{"npm_settings on nuget", "nuget", func(t *testing.T, m *secureRegistryPolicyResourceModel) {
			m.NpmSettings = mustBuildTestNpmSettingsObject(t, true)
		}, `npm_settings is not applicable`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := newEcosystemModel(tt.registry)
			tt.mutate(t, &m)
			resp := &fwresource.ValidateConfigResponse{}
			(&secureRegistryPolicyResource{}).ValidateConfig(context.Background(), fwresource.ValidateConfigRequest{Config: testSecureRegistryPolicyConfig(t, m)}, resp)
			if tt.wantError == "" {
				assert.False(t, resp.Diagnostics.HasError(), "diagnostics: %v", resp.Diagnostics)
				return
			}
			require.True(t, resp.Diagnostics.HasError())
			assert.Regexp(t, regexp.MustCompile(tt.wantError), resp.Diagnostics.Errors()[0].Detail())
		})
	}
}

func TestSecureRegistryPolicyResource_NuGetTemplateMustBeASCII(t *testing.T) {
	t.Parallel()

	nuget, ok := testSecureRegistryPolicySchema(t).Attributes["nuget_settings"].(resourceschema.SingleNestedAttribute)
	require.True(t, ok)
	tmplAttr, ok := nuget.Attributes["block_message_template"].(resourceschema.StringAttribute)
	require.True(t, ok)
	require.Len(t, tmplAttr.Validators, 1)

	for _, tc := range []struct {
		tmpl    string
		wantErr bool
	}{
		{"Ask #security about {{package}}", false},
		{"Ask the security team \u2013 {{package}}", true}, // en dash
		{"{{unknown}}", true},
	} {
		resp := &validator.StringResponse{}
		tmplAttr.Validators[0].ValidateString(context.Background(), validator.StringRequest{
			Path:        path.Root("nuget_settings").AtName("block_message_template"),
			ConfigValue: types.StringValue(tc.tmpl),
		}, resp)
		assert.Equal(t, tc.wantErr, resp.Diagnostics.HasError(), tc.tmpl)
	}
}

func TestSecureRegistryPolicyResource_buildUpsertRequest_NuGetAndPackagistSettings(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	r := &secureRegistryPolicyResource{}
	var diags diag.Diagnostics

	// nuget: the planned template is sent.
	plan := &secureRegistryPolicyResourceModel{Registry: types.StringValue("nuget"), NuGetSettings: nugetSettingsWith(types.StringValue("Ask #security"))}
	req := r.buildUpsertRequest(ctx, plan, nil, &diags)
	require.False(t, diags.HasError())
	require.NotNil(t, req.NuGetSettings)
	require.NotNil(t, req.NuGetSettings.BlockMessageTemplate)
	assert.Equal(t, "Ask #security", *req.NuGetSettings.BlockMessageTemplate)

	// nuget: a block with no template, never set before, omits it (preserve-on-omit).
	req = r.buildUpsertRequest(ctx, &secureRegistryPolicyResourceModel{Registry: types.StringValue("nuget"), NuGetSettings: nugetSettingsWith(types.StringNull())}, nil, &diags)
	require.NotNil(t, req.NuGetSettings)
	assert.Nil(t, req.NuGetSettings.BlockMessageTemplate)

	// nuget: a template dropped from config is cleared with "".
	req = r.buildUpsertRequest(ctx, &secureRegistryPolicyResourceModel{Registry: types.StringValue("nuget"), NuGetSettings: nugetSettingsWith(types.StringNull())}, plan, &diags)
	require.NotNil(t, req.NuGetSettings.BlockMessageTemplate)
	assert.Equal(t, "", *req.NuGetSettings.BlockMessageTemplate)

	// nuget: the whole block removed is cleared with "".
	req = r.buildUpsertRequest(ctx, &secureRegistryPolicyResourceModel{Registry: types.StringValue("nuget"), NuGetSettings: types.ObjectNull(nugetSettingsAttrTypes)}, plan, &diags)
	require.NotNil(t, req.NuGetSettings)
	require.NotNil(t, req.NuGetSettings.BlockMessageTemplate)
	assert.Equal(t, "", *req.NuGetSettings.BlockMessageTemplate)

	// packagist: every field is sent.
	pplan := &secureRegistryPolicyResourceModel{Registry: types.StringValue("packagist"), PackagistSettings: packagistSettingsWith(true, true, true, tfStringSet(t, "acme/*"))}
	req = r.buildUpsertRequest(ctx, pplan, nil, &diags)
	require.False(t, diags.HasError())
	assert.Equal(t, &stepsecurityapi.PackagistSettingsControl{RewriteDistURLs: true, KeepSource: true, BlockDevVersions: true, DevVersionExemptions: []string{"acme/*"}}, req.PackagistSettings)

	// packagist: the block removed resets to defaults.
	req = r.buildUpsertRequest(ctx, &secureRegistryPolicyResourceModel{Registry: types.StringValue("packagist"), PackagistSettings: types.ObjectNull(packagistSettingsAttrTypes)}, pplan, &diags)
	assert.Equal(t, &stepsecurityapi.PackagistSettingsControl{}, req.PackagistSettings)

	// Neither block in plan or state: neither is sent.
	req = r.buildUpsertRequest(ctx, &secureRegistryPolicyResourceModel{Registry: types.StringValue("terraform")}, nil, &diags)
	assert.Nil(t, req.NuGetSettings)
	assert.Nil(t, req.PackagistSettings)
}

func TestSecureRegistryPolicyResource_applyAPIResponse_NuGetAndPackagistSettings(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	r := &secureRegistryPolicyResource{}
	var diags diag.Diagnostics
	untracked := &secureRegistryPolicyResourceModel{}
	tmpl := "Ask #security"
	empty := ""

	// Stored values populate state even when the block was untracked (import).
	model := &secureRegistryPolicyResourceModel{}
	r.applyAPIResponseToModel(ctx, untracked, model, &stepsecurityapi.SecureRegistryControls{
		Registry:          "nuget",
		NuGetSettings:     &stepsecurityapi.NuGetSettingsControl{BlockMessageTemplate: &tmpl},
		PackagistSettings: &stepsecurityapi.PackagistSettingsControl{BlockDevVersions: true, DevVersionExemptions: []string{"acme/*"}},
	}, &diags)
	require.False(t, diags.HasError())
	assert.Equal(t, types.StringValue(tmpl), model.NuGetSettings.Attributes()["block_message_template"])
	assert.Equal(t, types.BoolValue(true), model.PackagistSettings.Attributes()["block_dev_versions"])
	assert.Equal(t, tfStringSet(t, "acme/*"), model.PackagistSettings.Attributes()["dev_version_exemptions"])

	// Defaults on untracked blocks stay null.
	model = &secureRegistryPolicyResourceModel{}
	r.applyAPIResponseToModel(ctx, untracked, model, &stepsecurityapi.SecureRegistryControls{
		Registry:          "packagist",
		NuGetSettings:     &stepsecurityapi.NuGetSettingsControl{BlockMessageTemplate: &empty},
		PackagistSettings: &stepsecurityapi.PackagistSettingsControl{},
	}, &diags)
	assert.True(t, model.NuGetSettings.IsNull())
	assert.True(t, model.PackagistSettings.IsNull())

	// A tracked block at its defaults stays in state, keeping an explicit empty set and "".
	ref := &secureRegistryPolicyResourceModel{
		NuGetSettings:     nugetSettingsWith(types.StringValue("")),
		PackagistSettings: packagistSettingsWith(false, false, false, tfStringSet(t)),
	}
	model = &secureRegistryPolicyResourceModel{}
	r.applyAPIResponseToModel(ctx, ref, model, &stepsecurityapi.SecureRegistryControls{
		Registry:          "packagist",
		NuGetSettings:     &stepsecurityapi.NuGetSettingsControl{},
		PackagistSettings: &stepsecurityapi.PackagistSettingsControl{},
	}, &diags)
	require.False(t, diags.HasError())
	assert.Equal(t, nugetSettingsWith(types.StringValue("")), model.NuGetSettings)
	assert.Equal(t, packagistSettingsWith(false, false, false, tfStringSet(t)), model.PackagistSettings)
}

// TestSecureRegistryPolicyResource_applyAPIResponse_AbsentSettingsStayTracked covers the API
// omitting nuget_settings once its template is cleared, and packagist_settings after a
// reset: a block the reference tracks keeps its empty or default value instead of
// becoming null, which would show a diff on every plan.
func TestSecureRegistryPolicyResource_applyAPIResponse_AbsentSettingsStayTracked(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	r := &secureRegistryPolicyResource{}
	var diags diag.Diagnostics

	ref := &secureRegistryPolicyResourceModel{
		NuGetSettings:     nugetSettingsWith(types.StringNull()),
		PackagistSettings: packagistSettingsWith(false, false, false, types.SetNull(types.StringType)),
	}
	model := &secureRegistryPolicyResourceModel{}
	r.applyAPIResponseToModel(ctx, ref, model, &stepsecurityapi.SecureRegistryControls{Registry: "nuget"}, &diags)
	require.False(t, diags.HasError())
	assert.Equal(t, ref.NuGetSettings, model.NuGetSettings)
	assert.Equal(t, ref.PackagistSettings, model.PackagistSettings)

	// Untracked and absent stays null.
	model = &secureRegistryPolicyResourceModel{}
	r.applyAPIResponseToModel(ctx, &secureRegistryPolicyResourceModel{}, model, &stepsecurityapi.SecureRegistryControls{Registry: "nuget"}, &diags)
	assert.True(t, model.NuGetSettings.IsNull())
	assert.True(t, model.PackagistSettings.IsNull())
}

// TestAccSecureRegistryPolicyResource_Terraform covers the terraform registry: the
// supported controls with canonical patterns, import, and the plan-time rejection of a
// non-canonical pattern and of security-fix auto-exemption.
// Requires TF_ACC=1 and env vars STEP_SECURITY_API_KEY, STEP_SECURITY_CUSTOMER.
func TestAccSecureRegistryPolicyResource_Terraform(t *testing.T) {
	const name = "stepsecurity_secure_registry_policy.terraform_test"
	resourcehelper.Test(t, resourcehelper.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resourcehelper.TestStep{
			{
				Config: testAccSecureRegistryPolicyTerraformConfig(`["hashicorp/aws@*", "terraform-aws-modules/vpc/aws@5.*"]`, `["hashicorp/null@3.2.0"]`, ""),
				Check: resourcehelper.ComposeAggregateTestCheckFunc(
					resourcehelper.TestCheckResourceAttr(name, "registry", "terraform"),
					resourcehelper.TestCheckResourceAttr(name, "cooldown_control.exemption_list.#", "2"),
					resourcehelper.TestCheckResourceAttr(name, "compromised_packages_control.enabled", "true"),
					resourcehelper.TestCheckTypeSetElemAttr(name, "custom_block_list_control.patterns.*", "hashicorp/null@3.2.0"),
				),
			},
			{
				ResourceName:      name,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config:      testAccSecureRegistryPolicyTerraformConfig(`["registry.terraform.io/HashiCorp/aws@*"]`, `[]`, ""),
				ExpectError: regexp.MustCompile(`write it as "hashicorp/aws@\*"`),
			},
			{
				Config: testAccSecureRegistryPolicyTerraformConfig(`[]`, `[]`, `
    auto_exempt_security_fixes = {
      enabled      = true
      min_severity = "high"
    }`),
				ExpectError: regexp.MustCompile(`auto_exempt_security_fixes is not supported`),
			},
		},
	})
}

// TestAccSecureRegistryPolicyResource_Packagist covers the packagist registry and its
// settings block, including removing the block.
func TestAccSecureRegistryPolicyResource_Packagist(t *testing.T) {
	const name = "stepsecurity_secure_registry_policy.packagist_test"
	resourcehelper.Test(t, resourcehelper.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resourcehelper.TestStep{
			{
				Config: testAccSecureRegistryPolicyPackagistConfig(true),
				Check: resourcehelper.ComposeAggregateTestCheckFunc(
					resourcehelper.TestCheckResourceAttr(name, "registry", "packagist"),
					resourcehelper.TestCheckResourceAttr(name, "custom_block_list_control.patterns.#", "1"),
					resourcehelper.TestCheckResourceAttr(name, "packagist_settings.rewrite_dist_urls", "true"),
					resourcehelper.TestCheckResourceAttr(name, "packagist_settings.keep_source", "false"),
					resourcehelper.TestCheckResourceAttr(name, "packagist_settings.block_dev_versions", "true"),
					resourcehelper.TestCheckResourceAttr(name, "packagist_settings.dev_version_exemptions.#", "1"),
				),
			},
			{
				ResourceName:      name,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: testAccSecureRegistryPolicyPackagistConfig(false),
				Check:  resourcehelper.TestCheckNoResourceAttr(name, "packagist_settings"),
			},
		},
	})
}

// TestAccSecureRegistryPolicyResource_NuGetSettings covers nuget_settings, including
// clearing the template by removing the block.
func TestAccSecureRegistryPolicyResource_NuGetSettings(t *testing.T) {
	const name = "stepsecurity_secure_registry_policy.nuget_settings_test"
	resourcehelper.Test(t, resourcehelper.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resourcehelper.TestStep{
			{
				Config: testAccSecureRegistryPolicyNuGetSettingsConfig(true),
				Check:  resourcehelper.TestCheckResourceAttr(name, "nuget_settings.block_message_template", "False positive? Ask #security about {{package}}."),
			},
			{
				ResourceName:      name,
				ImportState:       true,
				ImportStateVerify: true,
			},
			{
				Config: testAccSecureRegistryPolicyNuGetSettingsConfig(false),
				Check:  resourcehelper.TestCheckNoResourceAttr(name, "nuget_settings"),
			},
		},
	})
}

func testAccSecureRegistryPolicyTerraformConfig(exemptions, patterns, autoExempt string) string {
	return testProviderConfig() + `
resource "stepsecurity_secure_registry_policy" "terraform_test" {
  registry = "terraform"

  cooldown_control = {
    enabled        = true
    period_in_days = 7
    exemption_list = ` + exemptions + autoExempt + `
  }

  compromised_packages_control = {
    enabled = true
  }

  custom_block_list_control = {
    enabled  = true
    patterns = ` + patterns + `
  }
}
`
}

func testAccSecureRegistryPolicyPackagistConfig(withSettings bool) string {
	settings := ""
	if withSettings {
		settings = `
  packagist_settings = {
    rewrite_dist_urls      = true
    block_dev_versions     = true
    dev_version_exemptions = ["acme/*"]
  }`
	}
	return testProviderConfig() + `
resource "stepsecurity_secure_registry_policy" "packagist_test" {
  registry = "packagist"

  cooldown_control = {
    enabled        = true
    period_in_days = 3
  }

  custom_block_list_control = {
    enabled  = true
    patterns = ["monolog/monolog@1.*"]
  }
` + settings + `
}
`
}

func testAccSecureRegistryPolicyNuGetSettingsConfig(withSettings bool) string {
	settings := ""
	if withSettings {
		settings = `
  nuget_settings = {
    block_message_template = "False positive? Ask #security about {{package}}."
  }`
	}
	return testProviderConfig() + `
resource "stepsecurity_secure_registry_policy" "nuget_settings_test" {
  registry = "nuget"

  compromised_packages_control = {
    enabled = true
  }
` + settings + `
}
`
}
