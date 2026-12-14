// Package brand holds the product name. It is the only place outside the
// module path, binary names and docs where the name appears, so a rename
// touches this file and nothing that is stored in a database.
package brand

import "strings"

// Name is the product name used in log and error prefixes and CLI help.
const Name = "hedgerow"

// Proxy and CLI are the binary names.
const (
	Proxy = Name + "-proxy"
	CLI   = Name
)

// PolicyFile is the default policy file name, and DraftPolicyFile the
// default output of scan.
const (
	PolicyFile      = Name + ".yaml"
	DraftPolicyFile = Name + ".draft.yaml"
)

// Prefix starts every error message the proxy itself produces.
const Prefix = Name + ": "

// Env returns the environment variable name for suffix, e.g. Env("POLICY").
func Env(suffix string) string { return strings.ToUpper(Name) + "_" + suffix }
