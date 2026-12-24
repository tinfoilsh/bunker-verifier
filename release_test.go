package bunkerverifier

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

const (
	sandboxTag        = "v0.1.61"
	sandboxPath       = "testdata/release-v0.1.61/"
	imageDigest       = "e023c7961fea9ee1d1118008b152dba5b6687ec0a16dc7e6f41ba189bdcef767"
	sandboxRepository = "tinfoilsh/confidential-agent-sandbox"
)

func fixture(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSharedAcceptance(t *testing.T) {
	var cases []struct {
		Name, From, To string
		Accept         bool
	}
	if err := json.Unmarshal(fixture(t, "testdata/acceptance.json"), &cases); err != nil || len(cases) == 0 {
		t.Fatalf("acceptance cases: %v", err)
	}
	template := fixture(t, sandboxPath+"tinfoil-config.yml")
	config := string(fixture(t, sandboxPath+"rendered.json"))
	want := Binding{Owner: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwner1", Instance: "11111111-1111-4111-8111-111111111111", Direct: true}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			rendered := config + tc.To
			if tc.From != "" {
				if strings.Count(config, tc.From) != 1 {
					t.Fatal("ambiguous fixture substitution")
				}
				rendered = strings.Replace(config, tc.From, tc.To, 1)
			}
			err := CheckTemplate(template, Deployment{Repo: sandboxRepository, Config: rendered}, false)
			if err == nil {
				env, readErr := MeasuredEnvironment(rendered)
				if readErr != nil {
					t.Fatal(readErr)
				}
				err = want.Check(env)
			}
			if (err == nil) != tc.Accept {
				t.Fatalf("expected acceptance %t, error: %v", tc.Accept, err)
			}
		})
	}
}

type published struct {
	template      []byte
	imageApproved bool
}

func (p *published) FetchReleaseAsset(_ context.Context, repo, tag, name string, limit int64) ([]byte, error) {
	if repo != sandboxRepository || tag != sandboxTag || name != "tinfoil-config.yml" || int64(len(p.template)) > limit {
		return nil, errors.New("unknown release")
	}
	return p.template, nil
}

func (p *published) VerifyProvenance(_ context.Context, repo, workflow, ref string, digest [sha256.Size]byte) error {
	if repo == sandboxRepository {
		if workflow == "tinfoil-release-publish.yml" && ref == "refs/tags/"+sandboxTag && digest == sha256.Sum256(p.template) {
			return nil
		}
		if workflow == "tinfoil-release.yml" && ref == "refs/heads/main" && hex.EncodeToString(digest[:]) == imageDigest && p.imageApproved {
			return nil
		}
	}
	return errors.New("unapproved build")
}

func TestOfficialAndCustomReleases(t *testing.T) {
	ctx := t.Context()
	p := &published{template: fixture(t, sandboxPath+"tinfoil-config.yml")}
	c := NewReleases(p, p)
	row := Deployment{Repo: sandboxRepository, Tag: sandboxTag, Config: string(fixture(t, sandboxPath+"rendered.json"))}
	if err := c.Verify(ctx, row); err == nil || !strings.Contains(err.Error(), "unapproved build") {
		t.Fatalf("unapproved image: %v", err)
	}
	p.imageApproved = true
	if err := c.Verify(ctx, row); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := c.Verify(cancelled, row); !errors.Is(err, context.Canceled) {
		t.Fatalf("cached result ignored cancellation: %v", err)
	}
	if err := c.VerifyCustom(ctx, row, func(string) error {
		t.Fatal("owner approval cannot replace provenance for an official image")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	untrusted := row
	untrusted.Config = strings.Replace(row.Config, imageDigest, strings.Repeat("a", len(imageDigest)), 1)
	if err := c.VerifyCustom(ctx, untrusted, func(string) error { return nil }); err == nil {
		t.Fatal("custom approval replaced official image verification")
	}
	row.Config = strings.Replace(row.Config, "ghcr.io/"+sandboxRepository, "ghcr.io/example/custom", 1)
	if err := c.Verify(ctx, row); err == nil {
		t.Fatal("custom image accepted for a managed Bunker")
	}
	refused := errors.New("owner refused")
	if err := c.VerifyCustom(ctx, row, func(string) error { return refused }); !errors.Is(err, refused) {
		t.Fatalf("approval: %v", err)
	}
	var approved string
	if err := c.VerifyCustom(ctx, row, func(digest string) error { approved = digest; return nil }); err != nil || approved != ConfigDigest([]byte(row.Config)) {
		t.Fatalf("wrong approval: %s %v", approved, err)
	}
	if err := c.Verify(ctx, row); err == nil {
		t.Fatal("custom approval leaked to a managed Bunker")
	}
}
