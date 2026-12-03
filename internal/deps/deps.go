//go:build tools

// Package deps pins the public libraries aja is moving to, so `go mod vendor`
// keeps them available to builds that have no network. Remove an import here
// once real code imports the package.
package deps

import (
	_ "github.com/go-webauthn/webauthn/webauthn"
	_ "github.com/hashicorp/hcl/v2"
	_ "github.com/hashicorp/hcl/v2/hclsyntax"
	_ "github.com/hashicorp/hcl/v2/hclwrite"
)
