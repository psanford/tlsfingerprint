package httpfingerprint

import (
	"context"

	"github.com/psanford/tlsfingerprint"
)

type ctxKey string

var (
	fpContextKey = ctxKey("fp")
)

// FingerprintFromContext retrieves the TLS fingerprint from the request context.
// It returns nil if no fingerprint is available (e.g., for non-TLS connections or
// if the fingerprint extraction failed).
func FingerprintFromContext(ctx context.Context) *tlsfingerprint.Fingerprint {
	fpI := ctx.Value(fpContextKey)
	if fpI == nil {
		return nil
	}
	return fpI.(*tlsfingerprint.Fingerprint)
}

func withFpContext(ctx context.Context, fp *tlsfingerprint.Fingerprint) context.Context {
	return context.WithValue(ctx, fpContextKey, fp)
}
