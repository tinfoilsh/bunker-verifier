package bunkerverifier

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"golang.org/x/crypto/ssh"
)

type keys map[string]string

func (k keys) CryptoMaterialData(id, format string) (string, bool) {
	v, ok := k[id]
	return v, ok && format == document.KeySPKIV1Format
}

func TestEndorsedKeys(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	session, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki := func(key any) string {
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(der)
	}
	evidence := keys{"host-ssh": spki(public), "owner-session": spki(session.PublicKey())}
	host, err := EndorsedHostKey("example", evidence)
	if err != nil || !public.Equal(host.(ssh.CryptoPublicKey).CryptoPublicKey()) {
		t.Fatalf("SSH key: %v", err)
	}
	peer, err := EndorsedSessionKey("example", evidence)
	if err != nil || string(peer) != string(session.PublicKey().Bytes()) {
		t.Fatalf("session key: %v", err)
	}
	evidence["host-ssh"], evidence["owner-session"] = evidence["owner-session"], evidence["host-ssh"]
	if _, err := EndorsedHostKey("example", evidence); err == nil {
		t.Fatal("accepted a session key for SSH")
	}
	if _, err := EndorsedSessionKey("example", evidence); err == nil {
		t.Fatal("accepted an SSH key for Noise")
	}
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		evidence["host-ssh"] = spki(key.Public())
		got, err := EndorsedHostKey("example", evidence)
		if curve == elliptic.P256() {
			if err != nil || !key.PublicKey.Equal(got.(ssh.CryptoPublicKey).CryptoPublicKey()) {
				t.Fatalf("sandbox host key: %v", err)
			}
		} else if err == nil {
			t.Fatal("accepted unsupported host key algorithm")
		}
	}
	evidence["owner-session"] = strings.ToUpper(spki(session.PublicKey()))
	if _, err := EndorsedSessionKey("example", evidence); err == nil {
		t.Fatal("accepted noncanonical key encoding")
	}
}

func TestRegistryPinBindsRevisionAndConfig(t *testing.T) {
	const name = "/acme/project/release-1"
	const digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	pin, err := RegistryPin(name, digest)
	if err != nil || pin.Project != "acme/project@release-1@sha256:"+digest {
		t.Fatalf("pin: %+v, %v", pin, err)
	}
	if _, err := RegistryPin(name, ""); err == nil {
		t.Fatal("accepted a missing digest")
	}
	config := verify.ConfigVerification{Source: verify.SourceEndorsement, Name: name, Digest: digest}
	if !matchesPin(config, pin) {
		t.Fatal("rejected a matching endorsed deployment")
	}
	for _, other := range []verify.Pin{{}, {Project: "acme/project@release-1"}, {Project: pin.Project, Repo: SandboxRepo()}, {Project: strings.Replace(pin.Project, "release-1", "release-2", 1)}} {
		if matchesPin(config, other) {
			t.Fatalf("accepted a different or incomplete pin: %+v", other)
		}
	}
	config.Source = verify.SourceEmbedded
	if !matchesPin(config, verify.Pin{}) || matchesPin(config, pin) {
		t.Fatal("embedded and registry trust were not distinguished")
	}
}
