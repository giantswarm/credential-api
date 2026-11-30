// Package api publishes the credential-api contract. The OpenAPI document is what managers and
// the portal build against; the service serves it at /v1/openapi.yaml.
package api

import _ "embed"

// OpenAPI is the HTTP contract.
//
//go:embed openapi.yaml
var OpenAPI []byte
