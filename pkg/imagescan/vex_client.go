package imagescan

import (
	"cmp"
	"context"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/anchore/grype/grype/match"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/openvex/go-vex/pkg/csaf"
	"github.com/openvex/go-vex/pkg/vex"
	packageurl "github.com/package-url/packageurl-go"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	"github.com/sigstore/cosign/v3/pkg/oci"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/cosign/v3/pkg/oci/static"
	sigs "github.com/sigstore/cosign/v3/pkg/signature"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

const (
	defaultVEXLookupTimeout = 30 * time.Second
	vexDeadlineHeadroom     = 2 * time.Second
	minVEXDeadlineHeadroom  = 50 * time.Millisecond
)

// VexClient fetches verified VEX documents for a resolved registry image.
type VexClient interface {
	GetVexStatuses(ctx context.Context, imageRef string) (map[string]cautils.VexStatus, error)
}

type cosignVexClient struct {
	publicKey string
	opts      []remote.Option
	transport http.RoundTripper
}

// NewVexClient uses an explicitly trusted PEM public key. Without one, scans
// must not let registry publishers suppress findings or perform extra lookups.
func NewVexClient() VexClient {
	return newVexClient(nil)
}

func newVexClient(opts []remote.Option) VexClient {
	return newVexClientWithTransport(opts, nil)
}

func newVexClientWithTransport(opts []remote.Option, transport http.RoundTripper) VexClient {
	return &cosignVexClient{
		publicKey: strings.TrimSpace(os.Getenv("KUBESCAPE_VEX_PUBLIC_KEY")),
		opts:      opts,
		transport: transport,
	}
}

// vexEnrichmentContext bounds optional VEX enrichment to maxTimeout while
// leaving headroom before parent's deadline (or outerDeadline, whichever is
// earlier) so already-computed vulnerability findings can be returned before
// the caller times out.
func vexEnrichmentContext(parent context.Context, maxTimeout time.Duration, outerDeadline time.Time) (context.Context, context.CancelFunc, bool) {
	if parent.Err() != nil {
		return nil, func() {}, false
	}
	timeout := maxTimeout
	deadline, hasDeadline := parent.Deadline()
	if !outerDeadline.IsZero() && (!hasDeadline || outerDeadline.Before(deadline)) {
		deadline = outerDeadline
		hasDeadline = true
	}
	if hasDeadline {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, func() {}, false
		}
		headroom := min(vexDeadlineHeadroom, max(minVEXDeadlineHeadroom, remaining/10))
		budget := remaining - headroom
		if budget <= 0 {
			return nil, func() {}, false
		}
		if budget < timeout {
			timeout = budget
		}
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	return ctx, cancel, true
}

// referrersCompletenessTransport scopes OCI referrers completeness enforcement
// to VEX discovery. It follows allowed HTTP redirects while tracking the
// redirected URL chain and fails closed if any referrers response (initial,
// intermediate, or final) advertises pagination via a Link header or attempts
// an HTTPS-to-HTTP scheme downgrade.
type referrersCompletenessTransport struct {
	base    http.RoundTripper
	mu      sync.Mutex
	tracked map[string]struct{}
}

func newReferrersCompletenessTransport(base http.RoundTripper) *referrersCompletenessTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	return &referrersCompletenessTransport{
		base:    base,
		tracked: make(map[string]struct{}),
	}
}

func isReferrersRequestPath(p string) bool {
	return strings.HasSuffix(path.Dir(p), "/referrers")
}

func normalizeReferrersTrackURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	if u.Fragment == "" && u.RawFragment == "" {
		return u.String()
	}
	clone := *u
	clone.Fragment = ""
	clone.RawFragment = ""
	return clone.String()
}

func (t *referrersCompletenessTransport) isTracked(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.tracked[rawURL]
	return ok
}

func (t *referrersCompletenessTransport) track(rawURL string) {
	if rawURL == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tracked[rawURL] = struct{}{}
}

func (t *referrersCompletenessTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var normalizedURL string
	if req != nil && req.URL != nil {
		normalizedURL = normalizeReferrersTrackURL(req.URL)
	}
	isTrackedRedirect := t.isTracked(normalizedURL)
	isReferrers := req != nil && req.URL != nil && (isReferrersRequestPath(req.URL.Path) || isTrackedRedirect)
	resp, err := t.base.RoundTrip(req)
	if err != nil || !isReferrers {
		return resp, err
	}

	if len(resp.Header.Values("Link")) > 0 {
		_ = resp.Body.Close()
		return nil, errors.New("incomplete registry referrers listing")
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := strings.TrimSpace(resp.Header.Get("Location"))
		if loc != "" {
			nextURL, parseErr := req.URL.Parse(loc)
			if parseErr != nil {
				_ = resp.Body.Close()
				return nil, fmt.Errorf("invalid registry referrers redirect location")
			}
			if !strings.EqualFold(nextURL.Scheme, "https") && !strings.EqualFold(nextURL.Scheme, "http") {
				_ = resp.Body.Close()
				return nil, fmt.Errorf("unsupported registry referrers redirect scheme %q", nextURL.Scheme)
			}
			if strings.EqualFold(req.URL.Scheme, "https") && !strings.EqualFold(nextURL.Scheme, "https") {
				_ = resp.Body.Close()
				return nil, errors.New("refusing insecure redirect for registry referrers listing")
			}
			t.track(normalizeReferrersTrackURL(nextURL))
		}
	}

	// The pinned registry client treats 400/404/406 and non-index 200 responses
	// as "Referrers API unsupported" and falls back to the sha256-<digest> tag,
	// returning an empty index when that tag is absent. After a redirect, that
	// fallback would hide unread bundle attestations.
	if isTrackedRedirect {
		switch resp.StatusCode {
		case http.StatusOK:
			if resp.Header.Get("Content-Type") == string(types.OCIImageIndex) {
				break
			}
			fallthrough
		case http.StatusBadRequest, http.StatusNotFound, http.StatusNotAcceptable:
			_ = resp.Body.Close()
			return nil, errors.New("redirected registry referrers response is not an OCI index")
		}
	}

	return resp, nil
}

func (c *cosignVexClient) GetVexStatuses(ctx context.Context, imageRef string) (map[string]cautils.VexStatus, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.publicKey == "" {
		return nil, nil
	}
	ref, err := name.NewDigest(imageRef)
	if err != nil {
		return nil, fmt.Errorf("VEX requires an image digest: %w", err)
	}
	key, err := sigs.LoadPublicKeyRaw([]byte(c.publicKey), crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("loading VEX public key: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, defaultVEXLookupTimeout)
	defer cancel()
	opts := c.opts
	transport := c.transport
	if len(opts) == 0 {
		_, opts, transport, err = prepareGuardedRemoteClient(ctx, ref, RegistryCredentials{}, nil, nil)
		if err != nil {
			return nil, err
		}
	}
	opts = append(slices.Clip(opts), remote.WithContext(ctx))
	check := cosign.CheckOpts{
		RegistryClientOpts: []ociremote.Option{ociremote.WithRemoteOptions(opts...)},
		SigVerifier:        key,
		ClaimVerifier:      cosign.IntotoSubjectClaimVerifier,
		// Trust is pinned to the supplied key, including for offline signers.
		IgnoreTlog:      true,
		TrustedMaterial: &root.BaseTrustedMaterial{},
		NewBundleFormat: true,
	}
	hash, err := v1.NewHash(ref.Identifier())
	if err != nil {
		return nil, err
	}
	atts, err := verifiedVEXBundles(ctx, ref, hash, opts, transport, &check)
	if err != nil {
		return nil, fmt.Errorf("looking up VEX bundles: %w", err)
	}
	check.NewBundleFormat = false
	check.TrustedMaterial = nil
	legacy, err := verifiedLegacyVEX(ctx, ref, hash, &check)
	if err != nil {
		return nil, fmt.Errorf("looking up legacy VEX attestations: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(atts)+len(legacy) == 0 {
		return nil, errors.New("no verified image attestations")
	}
	statuses := make(map[string]cautils.VexStatus)
	for _, att := range append(atts, legacy...) {
		raw, err := att.Payload()
		if err != nil {
			return nil, err
		}
		if err := readVEX(raw, ref, statuses); err != nil {
			return nil, fmt.Errorf("reading verified VEX: %w", err)
		}
	}
	return statuses, nil
}

// Cosign's aggregate verification tolerates unreadable entries. VEX needs
// every candidate to be readable before it can rule out conflicting claims.
// Keep retrieval errors distinct from signatures that do not match our key.
func verifiedVEXBundles(ctx context.Context, ref name.Digest, hash v1.Hash, opts []remote.Option, transport http.RoundTripper, check *cosign.CheckOpts) ([]oci.Signature, error) {
	referrersClientOpts := check.RegistryClientOpts
	if transport != nil {
		referrersOpts := append(slices.Clip(opts), remote.WithTransport(newReferrersCompletenessTransport(transport)))
		referrersClientOpts = []ociremote.Option{ociremote.WithRemoteOptions(referrersOpts...)}
	}
	index, err := ociremote.Referrers(ref, "", referrersClientOpts...)
	if err != nil {
		return nil, err
	}
	digest, err := hex.DecodeString(hash.Hex)
	if err != nil {
		return nil, err
	}
	policy := verify.WithArtifactDigest(hash.Algorithm, digest)
	var verified []oci.Signature
	for _, desc := range index.Manifests {
		target := ref.Context().Digest(desc.Digest.String())
		const bundleType = "application/vnd.dev.sigstore.bundle"
		if !strings.HasPrefix(desc.ArtifactType, bundleType) {
			// Some registries supply the config media type or omit the
			// artifact type. Check the layers before ignoring a referrer.
			raw, err := remote.Get(target, opts...)
			if err != nil {
				return nil, err
			}
			var manifest v1.Manifest
			if err := json.Unmarshal(raw.Manifest, &manifest); err != nil {
				return nil, err
			}
			if !slices.ContainsFunc(manifest.Layers, func(layer v1.Descriptor) bool {
				return strings.HasPrefix(string(layer.MediaType), bundleType)
			}) {
				continue
			}
		}
		bundle, err := ociremote.Bundle(target, check.RegistryClientOpts...)
		if err != nil {
			return nil, fmt.Errorf("reading bundle %s: %w", desc.Digest, err)
		}
		if bundle.GetDsseEnvelope() == nil {
			continue
		}
		if _, err := cosign.VerifyNewBundle(ctx, check, policy, bundle); err != nil {
			continue
		}
		payload, err := json.Marshal(bundle.GetDsseEnvelope())
		if err != nil {
			return nil, err
		}
		att, err := static.NewAttestation(payload)
		if err != nil {
			return nil, err
		}
		if err := check.ClaimVerifier(att, hash, check.Annotations); err == nil {
			verified = append(verified, att)
		}
	}
	return verified, nil
}

// Signatures returns an empty set for an absent .att tag. Copy each layer
// before verification so a failed download cannot look like an untrusted key.
func verifiedLegacyVEX(ctx context.Context, ref name.Digest, hash v1.Hash, check *cosign.CheckOpts) ([]oci.Signature, error) {
	tag, err := ociremote.AttestationTag(ref, check.RegistryClientOpts...)
	if err != nil {
		return nil, err
	}
	signatures, err := ociremote.Signatures(tag, check.RegistryClientOpts...)
	if err != nil {
		return nil, err
	}
	layers, err := signatures.Get()
	if err != nil {
		return nil, err
	}
	var verified []oci.Signature
	for i, layer := range layers {
		att, err := static.Copy(layer)
		if err != nil {
			return nil, fmt.Errorf("reading layer %d: %w", i, err)
		}
		if _, err := cosign.VerifyBlobAttestation(ctx, att, hash, check); err == nil {
			verified = append(verified, att)
		}
	}
	return verified, nil
}

// readVEX only handles DSSE envelopes already verified by cosign.
func readVEX(raw []byte, ref name.Digest, statuses map[string]cautils.VexStatus) error {
	var envelope struct {
		Payload []byte `json:"payload"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return err
	}
	var statement struct {
		PredicateType string          `json:"predicateType"`
		Predicate     json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(envelope.Payload, &statement); err != nil {
		return err
	}
	switch statement.PredicateType {
	case vex.TypeURI:
		return readOpenVEX(statement.Predicate, ref, statuses)
	case "https://docs.oasis-open.org/csaf/csaf/v2.0", "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf.json":
		return readCSAF(statement.Predicate, ref, statuses)
	}
	return nil
}

func readOpenVEX(raw []byte, ref name.Digest, statuses map[string]cautils.VexStatus) error {
	doc, err := vex.Parse(raw)
	if err != nil {
		return err
	}
	if (doc.Context != vex.TypeURI && !strings.HasPrefix(doc.Context, vex.TypeURI+"/")) || len(doc.Statements) == 0 {
		return errors.New("invalid OpenVEX document")
	}
	for _, s := range doc.Statements {
		if err := s.Validate(); err != nil {
			return err
		}
		id := cmp.Or(string(s.Vulnerability.Name), s.Vulnerability.ID)
		if id == "" || len(s.Products) == 0 {
			return errors.New("missing OpenVEX vulnerability or product")
		}
		for _, p := range s.Products {
			if !matchesOpenVEXProduct(p, ref) {
				continue
			}
			justification := cmp.Or(string(s.Justification), s.ImpactStatement)
			if err := addVEXStatus(statuses, id, s.Status, justification); err != nil {
				return err
			}
			if other := s.Vulnerability.ID; other != "" && other != id {
				if err := addVEXStatus(statuses, other, s.Status, justification); err != nil {
					return err
				}
			}
			for _, alias := range s.Vulnerability.Aliases {
				if err := addVEXStatus(statuses, string(alias), s.Status, justification); err != nil {
					return err
				}
			}
			break
		}
	}
	return nil
}

func matchesOpenVEXProduct(p vex.Product, ref name.Digest) bool {
	// The report is image-wide. A component-only assertion must not
	// suppress another vulnerable occurrence in the image.
	if len(p.Subcomponents) != 0 {
		return false
	}
	if hash := p.Hashes[vex.SHA256]; hash != "" {
		return "sha256:"+string(hash) == ref.DigestStr()
	}
	return matchesVEXImage(p.ID, ref) || matchesVEXImage(p.Identifiers[vex.PURL], ref)
}

func matchesVEXImage(id string, ref name.Digest) bool {
	if id == ref.String() || id == ref.DigestStr() {
		return true
	}
	p, err := packageurl.FromString(id)
	return err == nil && (p.Type == packageurl.TypeOCI || p.Type == packageurl.TypeDocker) && p.Version == ref.DigestStr() && p.Subpath == ""
}

// Different report formats use the match ID or the metadata ID. Reject
// contradictory assertions linked by Grype before either can hide a finding.
// Related CVEs in a multi-CVE advisory are not aliases of each other.
func checkVEXMatches(matches match.Matches, statuses map[string]cautils.VexStatus) error {
	if len(statuses) < 2 {
		return nil
	}
	var conflict error
	for m := range matches.Enumerate() {
		if conflict != nil {
			continue // drain the channel so Grype's producer can exit
		}
		v := m.Vulnerability
		id := v.ID
		primary, ok := statuses[cautils.VEXStatusKey(id)]
		if v.Metadata != nil {
			other, found := statuses[cautils.VEXStatusKey(v.Metadata.ID)]
			if ok && found && primary.Status != other.Status {
				conflict = fmt.Errorf("conflicting VEX statuses for %s and %s", id, v.Metadata.ID)
				continue
			}
			if !ok {
				id, primary, ok = v.Metadata.ID, other, found
			}
		}
		if !ok {
			continue
		}
		for _, ref := range v.RelatedVulnerabilities {
			if other, ok := statuses[cautils.VEXStatusKey(ref.ID)]; ok && other.Status != primary.Status {
				conflict = fmt.Errorf("conflicting VEX statuses for %s and %s", id, ref.ID)
				break
			}
		}
	}
	return conflict
}

func addVEXStatus(statuses map[string]cautils.VexStatus, id string, status vex.Status, justification string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("missing VEX vulnerability ID")
	}
	id = cautils.VEXStatusKey(id)
	// Registry order is not a reliable indication of which assertion is newer.
	if prev, ok := statuses[id]; ok {
		if prev.Status != string(status) {
			return fmt.Errorf("conflicting VEX statuses for %s", id)
		}
		if prev.Justification != "" || justification == "" {
			return nil
		}
	}
	statuses[id] = cautils.VexStatus{Status: string(status), Justification: justification}
	return nil
}

// Decode only the identification fields used for image matching. The CSAF
// helper also allows array values such as sbom_urls alongside the PURL.
type csafProduct struct {
	ID     string `json:"product_id"`
	Helper struct {
		PURL string `json:"purl"`
	} `json:"product_identification_helper"`
}

type csafBranch struct {
	Product  csafProduct  `json:"product"`
	Branches []csafBranch `json:"branches"`
}

func readCSAF(raw []byte, ref name.Digest, statuses map[string]cautils.VexStatus) error {
	var doc struct {
		Document struct {
			Category string `json:"category"`
		} `json:"document"`
		Products struct {
			Branches      []csafBranch  `json:"branches"`
			Names         []csafProduct `json:"full_product_names"`
			Relationships []struct {
				Product csafProduct `json:"full_product_name"`
			} `json:"relationships"`
			Groups []struct {
				ID       string   `json:"group_id"`
				Products []string `json:"product_ids"`
			} `json:"product_groups"`
		} `json:"product_tree"`
		Vulnerabilities []csaf.Vulnerability `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if doc.Document.Category != "csaf_vex" || len(doc.Vulnerabilities) == 0 {
		return errors.New("invalid CSAF VEX document")
	}
	branches := doc.Products.Branches
	for len(branches) > 0 {
		b := branches[0]
		branches = append(branches[1:], b.Branches...)
		doc.Products.Names = append(doc.Products.Names, b.Product)
	}
	for _, rel := range doc.Products.Relationships {
		doc.Products.Names = append(doc.Products.Names, rel.Product)
	}
	groups := make(map[string][]string)
	for _, group := range doc.Products.Groups {
		groups[group.ID] = group.Products
	}
	products := map[string]bool{}
	for _, p := range doc.Products.Names {
		if p.ID != "" && (matchesVEXImage(p.ID, ref) || matchesVEXImage(p.Helper.PURL, ref)) {
			products[p.ID] = true
		}
	}
	for _, v := range doc.Vulnerabilities {
		for status, ids := range v.ProductStatus {
			mapped := vex.StatusFromCSAF(status)
			switch status {
			case "first_affected", "last_affected":
				mapped = vex.StatusAffected
			case "first_fixed":
				mapped = vex.StatusFixed
			}
			for _, id := range ids {
				if !products[id] {
					continue
				}
				if !mapped.Valid() {
					return fmt.Errorf("unsupported CSAF product status %q for %s", status, v.CVE)
				}
				var justification string
				for _, flag := range v.Flags {
					if slices.Contains(flag.ProductIDs, id) || slices.ContainsFunc(flag.GroupIDs, func(group string) bool {
						return slices.Contains(groups[group], id)
					}) {
						justification = flag.Label
						break
					}
				}
				if err := addVEXStatus(statuses, v.CVE, mapped, justification); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
