package bunkerverifier

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Real workflow attestations for the image and template of the same release.
func releaseBuild(t *testing.T, image bool) (buildExpectation, []byte) {
	t.Helper()
	digest := sha256.Sum256(fixture(t, sandboxPath+"tinfoil-config.yml"))
	workflow, ref, file := "tinfoil-release-publish.yml", "refs/tags/v0.1.61", "template-proof.json"
	if image {
		raw, err := hex.DecodeString(imageDigest)
		if err != nil {
			t.Fatal(err)
		}
		digest = [sha256.Size]byte(raw)
		workflow, ref, file = "tinfoil-release.yml", "refs/heads/main", "image-proof.json"
	}
	build, err := expectedBuild(sandboxRepository, workflow, ref, digest)
	if err != nil {
		t.Fatal(err)
	}
	return build, fixture(t, sandboxPath+file)
}

func TestSignedReleaseEvidence(t *testing.T) {
	for _, image := range []bool{false, true} {
		build, listing := releaseBuild(t, image)
		var envelope attestationEnvelope
		if err := json.Unmarshal(listing, &envelope); err != nil || len(envelope.Attestations) != 1 {
			t.Fatalf("bad fixture: %v", err)
		}
		bundle := envelope.Attestations[0].Bundle
		if ok, err := verifyOneAttestation(bundle, build); !ok || err != nil {
			t.Fatalf("%s: %v", build.subject, err)
		}
		for _, field := range []string{"sig", "payload", "rawBytes", "rootHash", "payloadType", "mediaType"} {
			key := []byte(`"` + field + `":"`)
			index := bytes.Index(bundle, key)
			if index < 0 {
				t.Fatalf("fixture has no %s", field)
			}
			damaged := bytes.Clone(bundle)
			offset := index + len(key)
			if damaged[offset] == 'A' {
				damaged[offset] = 'B'
			} else {
				damaged[offset] = 'A'
			}
			if ok, err := verifyOneAttestation(damaged, build); ok || err == nil {
				t.Fatalf("accepted proof with damaged %s", field)
			}
		}
		for name, change := range map[string]func(*buildExpectation){
			"wrong repository": func(b *buildExpectation) { b.repo = MonitorRepo() },
			"wrong subject":    func(b *buildExpectation) { b.subject = "unrelated" },
			"wrong workflow":   func(b *buildExpectation) { b.workflow = "another.yml" },
			"wrong digest":     func(b *buildExpectation) { b.digest[0] ^= 1 },
			"wrong ref":        func(b *buildExpectation) { b.ref += "-other" },
		} {
			wrong := build
			change(&wrong)
			if ok, err := verifyOneAttestation(bundle, wrong); ok || err == nil {
				t.Fatalf("%s accepted %s", build.subject, name)
			}
		}
	}
}

func TestListingUsesOnlyInlineEvidence(t *testing.T) {
	build, listing := releaseBuild(t, true)
	onlyURL := `{"attestations":[{"bundle_url":"https://elsewhere.example/"}]}`
	answer := string(listing)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("User-Agent") != fetchUserAgent ||
			r.URL.Path != "/sha256:"+imageDigest {
			t.Error("unexpected provenance request")
		}
		_, _ = w.Write([]byte(answer))
	}))
	defer server.Close()
	client := NewGitHub("", 0)
	client.client.Transport = server.Client().Transport
	if err := client.verifyAttestation(t.Context(), server.URL, build); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{onlyURL, `{"attestations":[]}`, strings.Repeat(" ", policy.MaxProofBytes+1)} {
		answer = invalid
		if err := client.verifyAttestation(t.Context(), server.URL, build); err == nil {
			t.Error("accepted listing without signed evidence")
		}
	}
}

func TestReleaseFetchConstraints(t *testing.T) {
	client := NewGitHub("", 0)
	for _, tag := range []string{"", ".", "..", "v1/path", "refs/tags/v1", "v1?query", "v1#fragment"} {
		if _, err := client.FetchReleaseAsset(t.Context(), sandboxRepository, tag, policy.TemplateName, int64(policy.MaxConfigBytes)); err == nil || !strings.Contains(err.Error(), "unexpected release asset") {
			t.Fatalf("failed to reject tag %q locally: %v", tag, err)
		}
	}
	githubOrigin, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://github.com/tinfoilsh/confidential-agent-sandbox/releases/download/v1/tinfoil-config.yml", nil)
	if err != nil {
		t.Fatal(err)
	}
	proxyOrigin, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://github-proxy.tinfoil.sh/repos/tinfoilsh/confidential-agent-sandbox/attestations/sha256:00", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"https://release-assets.githubusercontent.com/asset", "https://cdn.github-assets.example/asset"} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.client.CheckRedirect(req, []*http.Request{githubOrigin}); err != nil {
			t.Errorf("rejected public HTTPS asset redirect to %s: %v", target, err)
		}
		if client.client.CheckRedirect(req, []*http.Request{proxyOrigin}) == nil {
			t.Errorf("accepted attestation proxy redirect to %s", target)
		}
	}
	for _, target := range []string{"http://github.com", "https://user@github.com", "https://github.com:8443", "https://127.0.0.1/asset", "https://169.254.169.254/asset", "https://localhost/asset", "https://internal.localhost/asset", "https://intranet/asset"} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if client.client.CheckRedirect(req, []*http.Request{githubOrigin}) == nil {
			t.Errorf("accepted redirect to %s", target)
		}
	}
}
