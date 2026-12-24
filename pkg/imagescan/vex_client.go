package imagescan

import (
	"cmp"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/openvex/go-vex/pkg/csaf"
	"github.com/openvex/go-vex/pkg/vex"
	packageurl "github.com/package-url/packageurl-go"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	sigs "github.com/sigstore/cosign/v3/pkg/signature"
	"github.com/sigstore/sigstore-go/pkg/root"
)

// VexClient fetches verified VEX documents for a resolved registry image.
type VexClient interface {
	GetVexStatuses(ctx context.Context, imageRef string) (map[string]cautils.VexStatus, error)
}

type cosignVexClient struct {
	publicKey string
	opts      []remote.Option
}

// NewVexClient uses an explicitly trusted PEM public key. Without one, scans
// must not let registry publishers suppress findings or perform extra lookups.
func NewVexClient() VexClient {
	return newVexClient(nil)
}

func newVexClient(opts []remote.Option) VexClient {
	return &cosignVexClient{publicKey: strings.TrimSpace(os.Getenv("KUBESCAPE_VEX_PUBLIC_KEY")), opts: opts}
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
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	opts := c.opts
	if len(opts) == 0 {
		_, opts, err = prepareGuardedRemoteClient(ctx, ref, RegistryCredentials{}, nil, nil)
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
	atts, _, bundleErr := cosign.VerifyImageAttestations(ctx, ref, &check)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Older cosign versions store DSSE envelopes under the digest's .att tag.
	check.NewBundleFormat = false
	check.TrustedMaterial = nil
	legacy, _, legacyErr := cosign.VerifyImageAttestations(ctx, ref, &check)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// An absent format or a set with no matching signatures contributes no
	// trusted statements. A failed registry read can hide a conflicting one.
	var noMatch *cosign.ErrNoMatchingAttestations
	if bundleErr != nil && !errors.As(bundleErr, &noMatch) {
		return nil, fmt.Errorf("looking up VEX bundles: %w", bundleErr)
	}
	if legacyErr != nil && !errors.As(legacyErr, &noMatch) {
		return nil, fmt.Errorf("looking up legacy VEX attestations: %w", legacyErr)
	}
	if len(atts)+len(legacy) == 0 {
		return nil, fmt.Errorf("no verified image attestations: %w", errors.Join(bundleErr, legacyErr))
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

func addVEXStatus(statuses map[string]cautils.VexStatus, id string, status vex.Status, justification string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("missing VEX vulnerability ID")
	}
	// Registry order is not a reliable indication of which assertion is newer.
	if prev, ok := statuses[id]; ok && prev.Status != string(status) {
		return fmt.Errorf("conflicting VEX statuses for %s", id)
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
