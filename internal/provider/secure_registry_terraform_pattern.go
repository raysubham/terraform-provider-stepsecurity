package provider

import (
	"fmt"
	"strings"
)

// terraformRegistryHost is the only registry the Secure Registry Terraform surface serves.
const terraformRegistryHost = "registry.terraform.io"

// canonicalTerraformPattern returns the form the Secure Registry API stores a Terraform
// exemption or block-list pattern in: "<address>@<version>", lowercased, without a
// leading registry.terraform.io/. The address is namespace/type (a provider) or
// namespace/name/system (a module); its segments hold a-z, 0-9, "-", "_" and the glob
// "*". The rules mirror the API's own, so a pattern accepted here is stored unchanged.
//
// The provider refuses a pattern that differs from its canonical form instead of
// rewriting it, because the API would echo the rewritten value and Terraform would
// report an inconsistent result after apply.
func canonicalTerraformPattern(pattern string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(pattern))
	at := strings.LastIndex(p, "@")
	if at <= 0 || at == len(p)-1 {
		return "", fmt.Errorf("expected <address>@<version>, for example hashicorp/aws@5.* or terraform-aws-modules/vpc/aws@*")
	}
	name, version := p[:at], p[at+1:]
	if strings.ContainsAny(version, " /@?\t") {
		return "", fmt.Errorf("version %q is not valid", version)
	}

	name = strings.TrimPrefix(name, terraformRegistryHost+"/")
	if strings.Contains(name, "//") {
		return "", fmt.Errorf("a sub-directory (//) is not part of a package name; name the package, for example terraform-aws-modules/iam/aws@*")
	}
	parts := strings.Split(name, "/")
	if strings.Contains(parts[0], ".") {
		return "", fmt.Errorf("hostname %s is not supported; only %s packages are served", parts[0], terraformRegistryHost)
	}
	if len(parts) != 2 && len(parts) != 3 {
		return "", fmt.Errorf("expected namespace/type (provider) or namespace/name/system (module) before the @")
	}
	for _, part := range parts {
		if part == "" {
			return "", fmt.Errorf("the address has an empty segment")
		}
		for _, r := range part {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '*' {
				continue
			}
			return "", fmt.Errorf("character %q is not allowed in the address", r)
		}
	}
	return name + "@" + version, nil
}

// validateTerraformPattern returns an error when pattern is not a valid Terraform
// pattern in canonical form, naming the canonical form when one exists.
func validateTerraformPattern(pattern string) error {
	canonical, err := canonicalTerraformPattern(pattern)
	if err != nil {
		return fmt.Errorf("%q: %w", pattern, err)
	}
	if canonical != pattern {
		return fmt.Errorf("%q is not in canonical form: write it as %q (lowercase, without %s/)", pattern, canonical, terraformRegistryHost)
	}
	return nil
}
