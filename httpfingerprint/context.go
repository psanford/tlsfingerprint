package httpfingerprint

import (
	"context"

	"github.com/psanford/tlsfingerprint"
)

type ctxKey string

var (
	fpContextKey = ctxKey("fp")
)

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
