package bunkerverifier

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	sigverify "github.com/sigstore/sigstore-go/pkg/verify"
)

const (
	attestationsProxyHost = "github-proxy.tinfoil.sh"
	attestationsURLFormat = "https://" + attestationsProxyHost + "/repos/%s/attestations"
	releaseAssetURLFormat = "https://github.com/%s/releases/download/%s/%s"
	workflowSANFormat     = `https://github.com/%s/.github/workflows/%s@%s`
)

const (
	// fetchTimeout bounds each fetch, within the connect's own deadline.
	fetchTimeout      = 30 * time.Second
	fetchMaxRedirects = 10
	fetchUserAgent    = "tinfoil-bunker-verifier"
	releaseTagRef     = "refs/tags/"
)

//go:embed sigstore-root.json
var sigstoreTrustedRoot []byte

// ReleaseSource fetches a GitHub release's asset, unverified.
type ReleaseSource interface {
	FetchReleaseAsset(ctx context.Context, repo, tag, name string, limit int64) ([]byte, error)
}

// ProvenanceVerifier requires a Sigstore attestation of digest from repo's
// workflow, run at a ref matching the pattern ref.
type ProvenanceVerifier interface {
	VerifyProvenance(ctx context.Context, repo, workflow, ref string, digest [sha256.Size]byte) error
}

// GitHub fetches release assets from GitHub and verifies their provenance
// from GitHub's attestations, as tinfoil-cli does.
type GitHub struct {
	client    *http.Client
	userAgent string
}

var (
	_ ReleaseSource      = (*GitHub)(nil)
	_ ProvenanceVerifier = (*GitHub)(nil)
)

// NewGitHub is a GitHub over HTTPS with the CLI's redirect rules.
func NewGitHub(userAgent string, timeout time.Duration) *GitHub {
	if timeout <= 0 {
		timeout = fetchTimeout
	}
	if userAgent == "" {
		userAgent = fetchUserAgent
	}
	return &GitHub{client: fetchHTTPClient(timeout), userAgent: userAgent}
}

// fetchHTTPClient is updateHTTPClient.
func fetchHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 0 && strings.EqualFold(via[0].URL.Hostname(), attestationsProxyHost) {
			return errors.New("attestation proxy redirects are not allowed")
		}
		if req.URL.Scheme != "https" || req.URL.User != nil || !publicRedirectHost(req.URL) {
			return errors.New("update redirects must use HTTPS without credentials")
		}
		if len(via) >= fetchMaxRedirects {
			return errors.New("too many update redirects")
		}
		return nil
	}}
}

func publicRedirectHost(u *url.URL) bool {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || u.Port() != "" || net.ParseIP(host) != nil {
		return false
	}
	return host != "localhost" && !strings.HasSuffix(host, ".localhost") && strings.Contains(host, ".")
}

func officialRepo(repo string) bool {
	return repo == SandboxRepo() || repo == MonitorRepo()
}

func (g *GitHub) FetchReleaseAsset(ctx context.Context, repo, tag, name string, limit int64) ([]byte, error) {
	if !officialRepo(repo) || !tagPattern.MatchString(tag) || name != policy.TemplateName || limit <= 0 || limit > int64(policy.MaxConfigBytes) {
		return nil, errors.New("unexpected release asset")
	}
	return g.fetchData(ctx, fmt.Sprintf(releaseAssetURLFormat, repo, url.PathEscape(tag), name), limit)
}

// VerifyProvenance is the CLI's.
func (g *GitHub) VerifyProvenance(ctx context.Context, repo, workflow, ref string, digest [sha256.Size]byte) error {
	build, err := expectedBuild(repo, workflow, ref, digest)
	if err != nil {
		return err
	}
	return g.verifyAttestation(ctx, fmt.Sprintf(attestationsURLFormat, repo), build)
}

// workflowSAN is the signing certificate identity of repo's workflow run
// at a ref matching the pattern ref.
func workflowSAN(repo, workflow, ref string) string {
	return fmt.Sprintf(workflowSANFormat, repo, workflow, ref)
}

// releaseAsset is the CLI's ReleaseAsset: it downloads a GitHub release
// asset and requires its provenance from that tag's run of workflow.
func releaseAsset(ctx context.Context, source ReleaseSource, provenance ProvenanceVerifier, repo, tag, name, workflow string, limit int64) ([]byte, error) {
	data, err := source.FetchReleaseAsset(ctx, repo, tag, name, limit)
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", name, err)
	}
	if len(data) == 0 || int64(len(data)) > limit {
		return nil, errors.New("invalid template length")
	}
	data = bytes.Clone(data)
	if err := provenance.VerifyProvenance(ctx, repo, workflow, releaseTagRef+tag, sha256.Sum256(data)); err != nil {
		return nil, err
	}
	return data, nil
}

// attestationEnvelope is the GitHub API response for the attestations of one
// digest: a list of bundles, each served snappy-compressed from a short-lived
// URL in Azure blob storage.
type attestationEnvelope struct {
	Attestations []struct {
		Bundle jsontext.Value `json:"bundle"`
	} `json:"attestations"`
}

func (g *GitHub) verifyAttestation(ctx context.Context, endpointBase string, build buildExpectation) error {
	endpoint := endpointBase + "/sha256:" + hex.EncodeToString(build.digest[:])
	data, err := g.fetchData(ctx, endpoint, int64(policy.MaxProofBytes))
	if err != nil {
		return fmt.Errorf("fetching attestations: %w", err)
	}
	var envelope attestationEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return fmt.Errorf("decoding attestation list: %w", err)
	}
	if len(envelope.Attestations) == 0 {
		return errors.New("release has no attestations")
	}

	var lastErr error
	// Verify only the inline bundles. The listing cannot choose a second
	// destination for requests made by a client holding private credentials.
	for _, att := range envelope.Attestations[:min(len(envelope.Attestations), policy.MaxBundles)] {
		if err := ctx.Err(); err != nil {
			return err
		}
		ok, err := verifyOneAttestation(att.Bundle, build)
		if err != nil {
			lastErr = err
			continue
		}
		if ok {
			return ctx.Err()
		}
	}
	if lastErr != nil {
		return fmt.Errorf("verifying attestations: %w", lastErr)
	}
	return errors.New("no valid attestation matches")
}

// verifyOneAttestation fetches one bundle and verifies it end to end. It
// returns (true, nil) when the bundle authenticates the digest and (false,
// err) when it does not.
func verifyOneAttestation(bundleJSON []byte, build buildExpectation) (bool, error) {
	if len(bundleJSON) == 0 || len(bundleJSON) > policy.MaxProofBytes {
		return false, errors.New("invalid attestation bundle length")
	}

	var b bundle.Bundle
	b.Bundle = new(protobundle.Bundle)
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return false, fmt.Errorf("parsing attestation bundle: %w", err)
	}
	// Only the v0.3 single-certificate layout is accepted, matching the
	// SDKs: the legacy x509CertificateChain layout can carry extra CA
	// certificates under the signing certificate.
	if b.GetMediaType() != policy.BundleType || b.GetVerificationMaterial().GetCertificate() == nil || b.GetVerificationMaterial().GetX509CertificateChain() != nil {
		return false, errors.New("legacy bundle format not supported")
	}
	env := b.GetDsseEnvelope()
	if env == nil || env.GetPayloadType() != policy.PayloadType || len(env.GetSignatures()) != 1 {
		return false, errors.New("attestation bundle must carry exactly one DSSE signature")
	}

	trustRoot, err := root.NewTrustedRootFromJSON(sigstoreTrustedRoot)
	if err != nil {
		return false, fmt.Errorf("loading embedded trust root: %w", err)
	}
	verifier, err := sigverify.NewSignedEntityVerifier(
		trustRoot,
		sigverify.WithSignedCertificateTimestamps(1),
		sigverify.WithTransparencyLog(1),
		sigverify.WithObserverTimestamps(1),
	)
	if err != nil {
		return false, fmt.Errorf("creating verifier: %w", err)
	}

	sanMatcher, err := sigverify.NewSANMatcher(build.signer(), "")
	if err != nil {
		return false, fmt.Errorf("creating SAN matcher: %w", err)
	}
	issuerMatcher, err := sigverify.NewIssuerMatcher(policy.Issuer, "")
	if err != nil {
		return false, fmt.Errorf("creating issuer matcher: %w", err)
	}
	// runner_environment comes from the OIDC token, so a workflow retargeted
	// to self-hosted (operator-controlled) infrastructure cannot claim
	// github-hosted.
	certID, err := sigverify.NewCertificateIdentity(
		sanMatcher,
		issuerMatcher,
		certificate.Extensions{RunnerEnvironment: policy.Runner},
	)
	if err != nil {
		return false, fmt.Errorf("creating certificate identity: %w", err)
	}

	result, err := verifier.Verify(
		&b,
		sigverify.NewPolicy(
			sigverify.WithArtifactDigest("sha256", build.digest[:]),
			sigverify.WithCertificateIdentity(certID),
		),
	)
	if err != nil {
		return false, fmt.Errorf("attestation does not verify: %w", err)
	}
	// WithArtifactDigest matches the digest against any subject in the
	// statement: a release workflow attests all it builds in one
	// statement, so the digest must appear among the subjects.
	if result == nil || result.Statement == nil || len(result.Statement.Subject) == 0 {
		return false, errors.New("verified attestation carries no in-toto subject")
	}
	if err := build.check(result); err != nil {
		return false, err
	}
	return true, nil
}

// fetchData is fetchUpdateData, bounded by fetchTimeout as well as ctx.
func (g *GitHub) fetchData(ctx context.Context, endpoint string, limit int64) (data []byte, err error) {
	if g == nil || g.client == nil {
		return nil, errors.New("uninitialized GitHub verifier")
	}
	timeout := g.client.Timeout
	if timeout <= 0 {
		timeout = fetchTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", g.userAgent)
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("closing response: %w", closeErr))
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("download exceeds %d bytes", limit)
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("download exceeds %d bytes", limit)
	}
	return data, nil
}
