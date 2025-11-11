// Package fingerprintlistener provides a net.Listener wrapper that automatically
// extracts TLS fingerprints from incoming connections.
//
// It wraps connections to expose the extracted fingerprint through the Conn interface,
// allowing servers to inspect client TLS characteristics before completing the handshake.
package fingerprintlistener
