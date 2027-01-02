package quicbase

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"openproxy/core/kernel"
)

// Certificate pinning for the QUIC family (spec section 1.5:
// in v1 scope for this batch, the reverse of the TCP-family
// slices' ruling). The measured reality (S0 item 11, closed
// by discriminating samples against both consumers) is that
// pinSHA256 is ONE NAME FOR TWO DIALECTS:
//
//   - Hysteria2 native dialect: SHA-256 of the leaf
//     certificate's DER encoding, written as hex (colons
//     optional - the official client accepts both). This is
//     what `openssl x509 -fingerprint -sha256` prints, and
//     what hysteria2:// links carry.
//   - sing-box lineage dialect: SHA-256 of the certificate's
//     SubjectPublicKeyInfo (SPKI), written as base64. This is
//     sing-box's certificate_public_key_sha256, and the form
//     the unified model's stored values predominantly carry.
//
// The two dialects DO NOT interoperate (measured both ways:
// a hex-DER pin handed to the control group fails in its
// config parser; an SPKI pin handed to the official client
// fails the fingerprint comparison). The unified model's
// parser stores a hysteria2 link's pinSHA256 verbatim, with
// no conversion (S0 item 11, code-verified), so a value
// reaching this layer may be in either dialect.
//
// S1 disposition (this file): the self-developed engines
// discriminate BY ENCODING FORM, which is unambiguous - a
// 64-hex-digit string (colons stripped) decodes as hex to
// exactly 32 bytes and as base64 to 48, while a base64 SPKI
// pin decodes to exactly 32 bytes and is never 64 hex digits
// with the SPKI length. Each value is then checked against
// the object its own dialect names: hex form against the
// leaf DER fingerprint, base64 form against the SPKI
// fingerprint. Nothing is silently converted or mixed: a
// value that matches neither encoding is a configuration
// error (KindInvalidConfig), never a quietly skipped check.
// The control group's behaviour is unchanged (it consumes
// the SPKI dialect only, via the sing-box compile path);
// nodes whose stored pin is hex-DER therefore pin correctly
// on the self-developed backend and fail on the control
// group - a pre-existing chain property the S0 report
// recorded, not something this layer introduces or hides.
type pinKind int

const (
	pinDERHex     pinKind = iota // Hysteria2 native: SHA-256(leaf DER), hex
	pinSPKIBase64                // sing-box lineage: SHA-256(SPKI), base64
)

func (k pinKind) String() string {
	if k == pinDERHex {
		return "hex DER fingerprint (hysteria2 native dialect)"
	}
	return "base64 SPKI fingerprint (sing-box lineage dialect)"
}

type pinValue struct {
	kind pinKind
	want [32]byte
	raw  string
}

// parsePin classifies a model pin value by encoding form.
func parsePin(raw string) (pinValue, error) {
	v := strings.TrimSpace(raw)
	// Hex form: 64 hex digits with optional colon
	// separators. Checked first; a base64 SPKI value that
	// happened to consist solely of hex characters would
	// still decode to 48 bytes as base64, so this order
	// cannot misclassify by length - but an all-hex 64-char
	// value is, by the ecosystem's own writing conventions,
	// a DER fingerprint.
	if un := strings.ReplaceAll(v, ":", ""); len(un) == 64 && isHex(un) {
		b, err := hex.DecodeString(un)
		if err == nil && len(b) == 32 {
			var want [32]byte
			copy(want[:], b)
			return pinValue{kind: pinDERHex, want: want, raw: raw}, nil
		}
	}
	// Base64 form: standard or raw encoding, exactly 32
	// decoded bytes (a SHA-256 digest).
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(v); err == nil && len(b) == 32 {
			var want [32]byte
			copy(want[:], b)
			return pinValue{kind: pinSPKIBase64, want: want, raw: raw}, nil
		}
	}
	return pinValue{}, kernel.NewError(kernel.KindInvalidConfig, "quicbase.parsePin",
		"certificatePinSha256 matches neither pin dialect (64-digit hex DER fingerprint, or base64 32-byte SPKI fingerprint)", nil)
}

func isHex(s string) bool {
	for _, r := range s {
		if !('0' <= r && r <= '9' || 'a' <= r && r <= 'f' || 'A' <= r && r <= 'F') {
			return false
		}
	}
	return len(s) > 0
}

// check verifies the pin against the object its dialect
// names. It runs in addition to (never instead of) the
// standard chain verification, unless the node itself asked
// for allowInsecure - the same additive semantics S0 item 11
// measured on the official client.
func (p pinValue) check(leaf *x509.Certificate) error {
	var got [32]byte
	switch p.kind {
	case pinDERHex:
		got = sha256.Sum256(leaf.Raw)
	case pinSPKIBase64:
		got = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	}
	if got != p.want {
		return fmt.Errorf("quicbase: certificate pin mismatch (%s): peer leaf does not match the pinned hash", p.kind)
	}
	return nil
}

// pinVerifyHook builds a tls.Config.VerifyPeerCertificate
// hook enforcing the pin, for Dial. The returned hook checks
// the LEAF (first presented certificate) in the pin's own
// dialect.
func pinVerifyHook(raw string) (func(rawCerts [][]byte, _ [][]*x509.Certificate) error, error) {
	p, err := parsePin(raw)
	if err != nil {
		return nil, err
	}
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return fmt.Errorf("quicbase: peer presented no certificate to pin-check")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("quicbase: parse peer certificate: %w", err)
		}
		return p.check(leaf)
	}, nil
}

// PinDialect reports which dialect a model pin value is in,
// for callers (adapter logging, rigs) that need the
// classification without performing a check.
func PinDialect(raw string) (string, error) {
	p, err := parsePin(raw)
	if err != nil {
		return "", err
	}
	return p.kind.String(), nil
}
