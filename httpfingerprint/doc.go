// Package httpfingerprint provides an HTTP server wrapper that automatically
// extracts TLS fingerprints from client connections and makes them available
// through the request context.
//
// It integrates with the standard net/http package to provide transparent
// TLS fingerprinting for HTTPS servers.
package httpfingerprint
