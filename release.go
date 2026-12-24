package bunkerverifier

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"

	configendorsement "github.com/tinfoilsh/tinfoil-go/endorsement/config"
)

type Deployment struct {
	Repo, Tag, Config string
}

// releaseCacheEntries bounds each of the caches.
const releaseCacheEntries = 64

// Releases verifies Bunkers' releases, keeping in memory the templates it
// verified, by repo@tag, and the images whose provenance it verified, by
// image. A failure is not kept, so the next connect fetches again.
type Releases struct {
	source     ReleaseSource
	provenance ProvenanceVerifier

	mu        sync.Mutex
	templates map[string][]byte
	images    map[string]struct{}
}

func NewReleases(source ReleaseSource, provenance ProvenanceVerifier) *Releases {
	return &Releases{source: source, provenance: provenance, templates: map[string][]byte{}, images: map[string]struct{}{}}
}

// remember keeps v under key, making room by dropping an entry when m is
// full.
func remember[V any](m map[string]V, key string, v V) {
	if _, ok := m[key]; !ok && len(m) >= releaseCacheEntries {
		for k := range m {
			delete(m, k)
			break
		}
	}
	m[key] = v
}

// template is the release's template, with its provenance verified.
func (c *Releases) template(ctx context.Context, repo, tag string) ([]byte, error) {
	key := repo + "@" + tag
	c.mu.Lock()
	template, ok := c.templates[key]
	c.mu.Unlock()
	if ok {
		return bytes.Clone(template), nil
	}
	template, err := releaseAsset(ctx, c.source, c.provenance, repo, tag, policy.TemplateName, policy.TemplateWorkflow, configendorsement.MaxConfigSize)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	remember(c.templates, key, bytes.Clone(template))
	c.mu.Unlock()
	return template, nil
}

// image verifies that repo's release workflow built the image on main.
func (c *Releases) image(ctx context.Context, repo string, digest [sha256.Size]byte) error {
	key := policy.ImageRegistry + repo + "@sha256:" + hex.EncodeToString(digest[:])
	c.mu.Lock()
	_, ok := c.images[key]
	c.mu.Unlock()
	if ok {
		return nil
	}
	if err := c.provenance.VerifyProvenance(ctx, repo, policy.ImageWorkflow, policy.ImageRef, digest); err != nil {
		return err
	}
	c.mu.Lock()
	remember(c.images, key, struct{}{})
	c.mu.Unlock()
	return nil
}

// Verify checks the signed template and all image digests. The caller
// chooses the repository independently of the deployment it received.
func (c *Releases) Verify(ctx context.Context, row Deployment) error {
	return c.verify(ctx, row, nil)
}

// VerifyCustom checks an owner-provided sandbox against the selected
// official release. A third-party image needs approval of the full config.
func (c *Releases) VerifyCustom(ctx context.Context, row Deployment, approve func(digest string) error) error {
	if row.Repo != SandboxRepo() || approve == nil {
		return errors.New("custom sandboxes require an approval policy")
	}
	return c.verify(ctx, row, approve)
}

func (c *Releases) verify(ctx context.Context, row Deployment, approve func(string) error) error {
	repo := row.Repo
	if c == nil || c.source == nil || c.provenance == nil {
		return errors.New("missing release source or provenance verifier")
	}
	if !officialRepo(repo) || !tagPattern.MatchString(row.Tag) || row.Config == "" || len(row.Config) > policy.MaxConfigBytes {
		return errors.New("unexpected workload configuration")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	custom := approve != nil
	template, err := c.template(ctx, repo, row.Tag)
	if err != nil {
		return err
	}
	release, err := checkedConfig(template, row, custom)
	if err != nil {
		return err
	}
	if len(release.Containers) == 0 {
		return errors.New("release has no images")
	}
	// A tag can be cut from any commit, so the image must also be built from main.
	for _, container := range release.Containers {
		hexDigest, built := strings.CutPrefix(container.Image, policy.ImageRegistry+repo+"@sha256:")
		if !built && custom && pinnedImage.MatchString(container.Image) {
			if err := approve(ConfigDigest([]byte(row.Config))); err != nil {
				return err
			}
			continue
		}
		digest, err := hex.DecodeString(hexDigest)
		if !built || err != nil || len(digest) != sha256.Size || !pinnedImage.MatchString(container.Image) {
			return fmt.Errorf("unexpected image %s", container.Image)
		}
		if err := c.image(ctx, repo, [sha256.Size]byte(digest)); err != nil {
			return fmt.Errorf("image %s: %w", container.Image, err)
		}
	}
	return ctx.Err()
}

func ConfigDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
