// Hedgerow is a field-level encryption proxy for PostgreSQL and MongoDB.
//
// It sits between applications and the database and encrypts configured fields
// (for example emails, SSNs, names and addresses) with AES-256-GCM before they
// are stored. It decrypts them for database users allowed to see them, and
// rewrites exact-match lookups to blind indexes. Applications keep their
// drivers and queries; only the connection string changes.
//
// This module is not a library. Import paths under internal/ are not a public
// API. The installable commands are:
//
//	github.com/benc-data/hedgerow/cmd/hedgerow-proxy
//	github.com/benc-data/hedgerow/cmd/hedgerow
//	github.com/benc-data/hedgerow/cmd/alert-sink
//
// Status: beta. It has not had an independent security review.
// See https://github.com/benc-data/hedgerow and https://hedgerowdb.com.
package hedgerow
