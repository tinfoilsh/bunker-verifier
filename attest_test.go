package bunkerverifier

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"testing"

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
}
