package bunkerverifier

import (
	"crypto/ecdh"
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
	mode := ""
	if b.Direct {
		mode = policy.DirectMode
	}
	switch {
	case !ValidInstanceID(env[InstanceEnv]):
		return errors.New("bunker release lacks a measured instance ID")
	case env[InstanceEnv] != b.Instance:
		return errors.New("bunker measures instance ID different from the expected one")
	case env[DirectEnv] != mode:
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
	return report.VerifiedFacts, nil
}

func HostKeyID() string { return policy.HostKey }

func EndorsedHostKey(host string, verified Evidence) (ssh.PublicKey, error) {
	public, err := endorsedKey(host, verified, policy.HostKey)
	if err != nil {
		return nil, err
	}
	return ssh.NewPublicKey(public)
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
