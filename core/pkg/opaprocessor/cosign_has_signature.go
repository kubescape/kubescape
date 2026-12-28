package opaprocessor

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/cosign/v3/pkg/types"
)

type signatureCacheKey struct{}

// withSignatureCache returns ctx carrying the scan's signature lookups, image
// reference to bool. Rego's own memoization ends with each evaluation, and a
// large cluster is evaluated once per namespace.
func withSignatureCache(ctx context.Context, cache *sync.Map) context.Context {
	return context.WithValue(ctx, signatureCacheKey{}, cache)
}

func has_signature(ctx context.Context, img string) bool {
	cache, _ := ctx.Value(signatureCacheKey{}).(*sync.Map)
	if cache != nil {
		if signed, ok := cache.Load(img); ok {
			return signed.(bool)
		}
	}
	signed, err := lookupSignature(ctx, img)
	if err == nil && cache != nil {
		cache.Store(img, signed)
	}
	return signed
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
