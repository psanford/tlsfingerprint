// Package tlsfingerprint provides TLS client fingerprinting capabilities.
// It can parse TLS ClientHello messages and generate both JA3 and JA4
// fingerprints for identifying and categorizing TLS clients.
//
// The package supports extracting cipher suites, extensions, supported groups,
// ALPN protocols, signature algorithms, and other handshake parameters from
// TLS connections. It can compute both JA3 fingerprints (with MD5 hashes) and
// JA4 fingerprints (with SHA256 hashes) for fingerprinting purposes.
package tlsfingerprint
