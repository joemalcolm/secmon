// Package schemas embeds JSON Schema and OpenAPI definitions so they remain
// the single source of truth for both validation and HTTP publication.
package schemas

import _ "embed"

// PolicySchemaJSON is the JSON Schema 2020-12 document for secmon policy files (§12.3).
//
//go:embed policy.schema.json
var PolicySchemaJSON []byte

// OpenAPIJSON is the OpenAPI 3.1 document for the secmon Read API (§14.1).
//
//go:embed openapi.json
var OpenAPIJSON []byte
