package opaprocessor

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/cosign/v3/pkg/types"
	"golang.org/x/sync/singleflight"
)

type signatureCacheKey struct{}

// signatureCache holds the signature lookups of one scan by image digest, so a
// tag that moves during the scan is looked up again.
type signatureCache struct {
	results  sync.Map // digest reference to bool
	inflight singleflight.Group
}

// withSignatureCache returns ctx carrying the scan's signature lookups. Rego's
// own memoization ends with each evaluation, and a large cluster is evaluated
// once per namespace.
func withSignatureCache(ctx context.Context, cache *signatureCache) context.Context {
	return context.WithValue(ctx, signatureCacheKey{}, cache)
}

func has_signature(ctx context.Context, img string) bool {
	if cache, _ := ctx.Value(signatureCacheKey{}).(*signatureCache); cache != nil {
		if digest, err := resolveDigest(ctx, img); err == nil {
			return cache.lookup(ctx, digest)
		}
	}
	signed, _ := lookupSignature(ctx, img)
	return signed
}

// resolveDigest returns img as a reference to the digest it names now.
func resolveDigest(ctx context.Context, img string) (string, error) {
	ref, err := name.ParseReference(img)
	if err != nil {
		return "", err
	}
	if digest, ok := ref.(name.Digest); ok {
		return digest.Name(), nil
	}
	descriptor, err := remote.Head(ref, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain))
	if err != nil {
		return "", err
	}
	return ref.Context().Digest(descriptor.Digest.String()).Name(), nil
}

// lookup runs one lookup at a time for an image and keeps its complete answers.
func (c *signatureCache) lookup(ctx context.Context, img string) bool {
	for {
		if signed, ok := c.results.Load(img); ok {
			return signed.(bool)
		}
		inflight := c.inflight.DoChan(img, func() (any, error) {
			if signed, ok := c.results.Load(img); ok {
				return signed, nil
			}
			signed, err := lookupSignature(ctx, img)
			if err == nil {
				c.results.Store(img, signed)
			}
			return signed, err
		})
		var result singleflight.Result
		select {
		case <-ctx.Done():
			return false
		case result = <-inflight:
		}
		// The shared lookup ran on another caller's context. Run it again if
		// that context ended and ours did not.
		if result.Shared && ctx.Err() == nil && (errors.Is(result.Err, context.Canceled) || errors.Is(result.Err, context.DeadlineExceeded)) {
			continue
		}
		return result.Val.(bool)
	}
}

// lookupSignature reports whether img has a signature. An error means the
// registry did not give a complete answer, so false is not known to be true.
func lookupSignature(ctx context.Context, img string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	ref, err := name.ParseReference(img)
	if err != nil {
		return false, err
	}
	opts := []ociremote.Option{ociremote.WithMoreRemoteOptions(remote.WithContext(ctx))}
	entity, err := ociremote.SignedEntity(ref, opts...)
	if err != nil {
		return false, err
	}
	_, legacyErr := cosign.FetchSignatures(entity)
	if legacyErr == nil {
		return true, nil
	}
	// cosign has no typed error for this. If the text changes, unsigned images
	// are looked up again instead of cached.
	if legacyErr.Error() == "no signatures associated" {
		legacyErr = nil
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	digest, err := entity.Digest()
	if err != nil {
		return false, err
	}
	signed, bundleErr := hasSignatureBundle(ref.Context().Digest(digest.String()), digest, opts)
	if signed {
		return true, nil
	}
	return false, errors.Join(legacyErr, bundleErr)
}

// hasSignatureBundle reads the referrers itself because cosign.GetBundles
// drops the error of a bundle it could not fetch.
func hasSignatureBundle(ref name.Digest, digest v1.Hash, opts []ociremote.Option) (bool, error) {
	index, err := ociremote.Referrers(ref, "", opts...)
	if err != nil {
		return false, err
	}
	// As in cosign.GetBundles, an invalid entry fails the whole list.
	for _, referrer := range index.Manifests {
		if _, err := name.NewDigest(ref.Context().Name() + "@" + referrer.Digest.String()); err != nil {
			return false, err
		}
	}
	var errs []error
	for _, referrer := range index.Manifests {
		bundle, err := ociremote.Bundle(ref.Context().Digest(referrer.Digest.String()), opts...)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		envelope := bundle.GetDsseEnvelope()
		if !isCosignSignStatement(envelope.GetPayload(), digest) {
			continue
		}
		for _, signature := range envelope.GetSignatures() {
			if len(signature.GetSig()) > 0 {
				return true, nil
			}
		}
	}
	return false, errors.Join(errs...)
}

func isCosignSignStatement(statement []byte, digest v1.Hash) bool {
	var parsed struct {
		PredicateType string `json:"predicateType"`
		Subject       []struct {
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
	}
	if err := json.Unmarshal(statement, &parsed); err != nil || parsed.PredicateType != types.CosignSignPredicateType {
		return false
	}
	for _, subject := range parsed.Subject {
		if subject.Digest[digest.Algorithm] == digest.Hex {
			return true
		}
	}
	return false
}
