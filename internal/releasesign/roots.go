package releasesign

import _ "embed"

// stableRoot is the production trust root, epoch 1: teploy-dash's own
// online CI Ed25519 publisher key and the offline ML-DSA-65 co-signer key
// shared with teploy-cli. scripts/install.sh pins the same two keys; a test
// keeps them equal. Rotating either key needs a new epoch.
//
//go:embed roots/stable.json
var stableRoot []byte

// StableRoot returns the embedded production trust root.
func StableRoot() (*Root, error) { return ParseRoot(stableRoot) }

// StableRootJSON returns the exact embedded root bytes.
func StableRootJSON() []byte { return append([]byte(nil), stableRoot...) }
