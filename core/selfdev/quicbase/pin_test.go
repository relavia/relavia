package quicbase

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"
)

// TestPinDialects is the S1 pin-dialect disposition
// (adapter's adapter.go hysteria2 handling / spec S0 item
// 11): a stored pin is classified by ENCODING SHAPE - 64
// hex chars (colons allowed) mean the Hysteria-native DER
// fingerprint, base64-of-32-bytes means the sing-box-lineage
// SPKI fingerprint - and each dialect verifies against its
// own hash and fails against the other dialect's value.
// Cross-dialect confusion is exactly the S0 finding (the
// same field name, two different hashes); silently treating
// one as the other would fail every pinned node.
func TestPinDialects(t *testing.T) {
	leaf := selfSignedLeaf(t)
	derSum := sha256.Sum256(leaf.Raw)
	spkiSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	derHex := hex.EncodeToString(derSum[:])
	derHexColon := strings.Join(splitEvery(derHex, 2), ":")
	spkiB64 := base64.StdEncoding.EncodeToString(spkiSum[:])

	for _, tc := range []struct {
		name string
		pin  string
		want string // expected PinDialect result
	}{
		{"DER plain hex", derHex, "hex DER fingerprint (hysteria2 native dialect)"},
		{"DER colon hex", derHexColon, "hex DER fingerprint (hysteria2 native dialect)"},
		{"DER upper hex", strings.ToUpper(derHex), "hex DER fingerprint (hysteria2 native dialect)"},
		{"SPKI base64", spkiB64, "base64 SPKI fingerprint (sing-box lineage dialect)"},
	} {
		got, err := PinDialect(tc.pin)
		if err != nil || got != tc.want {
			t.Errorf("%s: PinDialect = %q, %v; want %q", tc.name, got, err, tc.want)
		}
		hook, err := pinVerifyHook(tc.pin)
		if err != nil {
			t.Fatalf("%s: hook build: %v", tc.name, err)
		}
		if err := hook([][]byte{leaf.Raw}, nil); err != nil {
			t.Errorf("%s: correct pin rejected: %v", tc.name, err)
		}
	}
	// Wrong value in the right shape must fail.
	hook, err := pinVerifyHook(hex.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if err := hook([][]byte{leaf.Raw}, nil); err == nil {
		t.Error("all-zero DER pin accepted a real certificate")
	}
	// The OTHER dialect's value must fail too: a DER pin
	// checked as DER but carrying the SPKI hash (and vice
	// versa) is the S0 cross-dialect trap.
	hook, err = pinVerifyHook(base64.StdEncoding.EncodeToString(derSum[:]))
	if err != nil {
		t.Fatal(err)
	}
	if err := hook([][]byte{leaf.Raw}, nil); err == nil {
		t.Error("DER hash carried in SPKI shape accepted (cross-dialect confusion)")
	}
	// Garbage is a configuration error, not a dialect.
	for _, bad := range []string{"", "zz", "AAAA", strings.Repeat("ab", 31), "abcd="} {
		if _, err := PinDialect(bad); err == nil {
			t.Errorf("PinDialect(%q) succeeded, want refusal", bad)
		}
	}
}

func splitEvery(s string, n int) []string {
	var out []string
	for i := 0; i < len(s); i += n {
		out = append(out, s[i:i+n])
	}
	return out
}

func selfSignedLeaf(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pin-test.invalid"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"pin-test.invalid"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}
