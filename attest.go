package bunkerverifier

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	configendorsement "github.com/tinfoilsh/tinfoil-go/endorsement/config"
	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"golang.org/x/crypto/ssh"
)

type Evidence interface {
	CryptoMaterialData(id, format string) (string, bool)
}

const (
	OwnerEnv    = "SANDBOX_OWNER_PUBLIC_KEY"
	InstanceEnv = "SANDBOX_INSTANCE_ID"
	DirectEnv   = "NO_MONITOR"
)

// Binding identifies the expected owner and instance independently of the
// config being verified.
type Binding struct {
	Owner, Instance string
	Direct          bool
}

func (b Binding) Check(env map[string]string) error {
	actual, present := env[DirectEnv]
	mode := ""
	if b.Direct {
		mode = policy.DirectMode
	}
	switch {
	case !ValidInstanceID(env[InstanceEnv]):
		return errors.New("bunker release lacks a measured instance ID")
	case env[InstanceEnv] != b.Instance:
		return errors.New("bunker measures instance ID different from the expected one")
	case !present || actual != mode:
		return errors.New("bunker measures a different connection mode")
	case b.Owner == "" || env[OwnerEnv] != b.Owner:
		return errors.New("bunker measures another owner key")
	}
	return nil
}

// VerifyEvidence verifies a relayed document with the caller's SDK trust
// configuration and fresh nonce. The SDK validates the collateral and pin.
func VerifyEvidence(v *verify.Verifier, doc, nonce []byte, pin verify.Pin) (*verify.VerifiedFacts, error) {
	if v == nil {
		return nil, errors.New("missing attestation verifier")
	}
	report, err := v.VerifyV3(doc, nonce, pin)
	if err != nil {
		return nil, err
	}
	if report == nil || report.VerifiedFacts == nil {
		return nil, errors.New("no verified attestation facts")
	}
	config, ok := report.VerifiedFacts.Config()
	if !ok || !matchesPin(config, pin) {
		return nil, errors.New("attestation lacks the expected pinned configuration")
	}
	return report.VerifiedFacts, nil
}

// An unnamed custom deployment must be pinned by the caller's embedded
// configuration. Registry trust on its own authorizes more than one workload.
func matchesPin(config verify.ConfigVerification, pin verify.Pin) bool {
	if pin == (verify.Pin{}) {
		return config.Source == verify.SourceEmbedded && config.Digest != ""
	}
	expected, err := RegistryPin(config.Name, config.Digest)
	return err == nil && config.Source == verify.SourceEndorsement && pin == expected
}

func HostKeyID() string { return policy.HostKey }

func EndorsedHostKey(host string, verified Evidence) (ssh.PublicKey, error) {
	public, err := endorsedKey(host, verified, policy.HostKey)
	if err != nil {
		return nil, err
	}
	switch key := public.(type) {
	case ed25519.PublicKey:
		return ssh.NewPublicKey(key)
	case *ecdsa.PublicKey:
		if key.Curve == elliptic.P256() {
			return ssh.NewPublicKey(key)
		}
	}
	return nil, fmt.Errorf("%s's attested %q key is not an Ed25519 or P-256 key", host, policy.HostKey)
}

func EndorsedSessionKey(host string, verified Evidence) ([]byte, error) {
	public, err := endorsedKey(host, verified, policy.SessionKey)
	if err != nil {
		return nil, err
	}
	key, ok := public.(*ecdh.PublicKey)
	if !ok || key.Curve() != ecdh.X25519() {
		return nil, fmt.Errorf("%s's attested %q key is not an X25519 key", host, policy.SessionKey)
	}
	return key.Bytes(), nil
}

func endorsedKey(host string, verified Evidence, id string) (any, error) {
	if verified == nil {
		return nil, errors.New("missing attested key evidence")
	}
	data, ok := verified.CryptoMaterialData(id, document.KeySPKIV1Format)
	if !ok {
		return nil, fmt.Errorf("%s endorses no attested %q key", host, id)
	}
	der, err := hex.DecodeString(data)
	if err != nil {
		return nil, fmt.Errorf("attested %q key is not hex: %w", id, err)
	}
	public, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("attested %q key is not SPKI: %w", id, err)
	}
	canonical, err := x509.MarshalPKIXPublicKey(public)
	if err != nil || hex.EncodeToString(canonical) != data {
		return nil, fmt.Errorf("attested %q key is not canonical SPKI", id)
	}
	return public, nil
}

// RegistryPin pins a registry revision to the digest of the exact bytes
// checked by the release verifier.
func RegistryPin(configName, digest string) (verify.Pin, error) {
	if digest == "" {
		return verify.Pin{}, errors.New("missing registry config digest")
	}
	identity, revision, err := configendorsement.ParseName(configName)
	if err != nil {
		return verify.Pin{}, fmt.Errorf("invalid registry config reference %q", configName)
	}
	pin := verify.Pin{Project: strings.TrimPrefix(identity, "/") + "@" + revision + "@sha256:" + digest}
	if _, _, _, err := verify.ParseReference(pin.Project); err != nil {
		return verify.Pin{}, fmt.Errorf("invalid registry config reference: %w", err)
	}
	return pin, nil
}
