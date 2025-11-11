// Package tlsfingerprint provides TLS client fingerprinting capabilities.
// It can parse TLS ClientHello messages and generate JA3 fingerprints
// for identifying and categorizing TLS clients.
//
// The package supports extracting cipher suites, extensions, supported groups,
// and other handshake parameters from TLS connections, and can compute
// both JA3 strings and their MD5 hashes for fingerprinting purposes.
package tlsfingerprint
