// Package awsiac embeds the Terraform and CloudFormation files that set up
// aja's AWS connector, so the docs page shows exactly what is in the repo.
package awsiac

import (
	"embed"
	"io/fs"
)

// Files holds deploy/aws/terraform and deploy/aws/cloudformation.
//
// An explicit list, not directories: a stray terraform.tfstate or .tfvars
// (which may hold secrets) must never be compiled into the binary.
//
//go:embed cloudformation/README.md
//go:embed cloudformation/aja-saml-provider.yaml
//go:embed cloudformation/aja-target-role.yaml
//go:embed terraform/README.md
//go:embed terraform/examples/single-account/README.md
//go:embed terraform/examples/single-account/main.tf
//go:embed terraform/examples/single-account/outputs.tf
//go:embed terraform/examples/single-account/variables.tf
//go:embed terraform/examples/single-account/versions.tf
//go:embed terraform/modules/aja-saml-provider/main.tf
//go:embed terraform/modules/aja-saml-provider/outputs.tf
//go:embed terraform/modules/aja-saml-provider/variables.tf
//go:embed terraform/modules/aja-saml-provider/versions.tf
//go:embed terraform/modules/aja-target-role/main.tf
//go:embed terraform/modules/aja-target-role/outputs.tf
//go:embed terraform/modules/aja-target-role/variables.tf
//go:embed terraform/modules/aja-target-role/versions.tf
var Files embed.FS

// File returns the content of one embedded file ("terraform/..." or
// "cloudformation/..."), or "" if there is none.
func File(path string) string {
	b, err := fs.ReadFile(Files, path)
	if err != nil {
		return ""
	}
	return string(b)
}
