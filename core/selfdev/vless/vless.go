// Package vless is the project's self-developed VLESS client
// engine (spec: docs/自研协议路线-04-vless.md). It implements
// the client outbound for the v1 scope of spec section 1.2 -
// the base form only (flow empty, encryption empty/none),
// raw/tcp direct connections with an optional outer TLS layer,
// TCP (Cmd 0x01) and native UDP (Cmd 0x02) - behind plain Go
// interfaces, so the composite adapter in core/selfdev can
// route VLESS nodes to it while sing-box remains the fallback
// backend and differential control group.
//
// VLESS in this form has NO protocol-internal cryptography
// (spec section 0 red line 1): no KDF, no AEAD, no timestamp
// authentication. The UUID travels in cleartext inside
// whatever outer layer the node carries, and the response
// header carries no authentication value. The three surfaces
// that do drag cryptography of their own - REALITY, XTLS
// Vision (flow), and VLESS Encryption - are all out of v1
// scope (spec section 1.3) and are refused or routed away by
// the composite adapter, never approximated here. The only
// cryptography this package touches is the standard library's
// TLS client for the outer layer.
//
// Measured facts this code is built on (S0, all black-box;
// see docs/自研协议路线-04-vless-S0核对报告.md):
//   - the version byte is 0 in both directions; 1 and 2 are
//     rejected by servers A and B (item 2);
//   - the request header is written as its own first write,
//     while the response header arrives merged with the first
//     payload write (item 4) - so the read side must parse the
//     response header out of a buffered stream, never assume
//     it arrives as its own segment;
//   - server A (Xray) does not compare UUID bytes 6 and 7,
//     server B (sing-box) compares all 16 (item 8) - the
//     engine always sends the node's exact UUID bytes; the
//     equivalence matters only to test-sample selection;
//   - native UDP return ceilings differ per server (A: 8190 B
//     with silent drop above it; B: 16382 B with truncation)
//     and B's packet reader is segment-sensitive, so every
//     UDP frame leaves this engine as ONE write (item 1). The
//     ceilings are server properties: this engine neither
//     splits nor pads datagrams, and an oversized datagram's
//     fate (silent drop, truncation) is the server's, never
//     papered over here.
//
// Credentials are UUIDs (spec 9.1 via spec section 0): they
// are never logged, and test values in this package's tests
// are TEST-ONLY.
package vless

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"openproxy/core/kernel"
	"openproxy/core/selfdev/shadowsocks"
)

// Command bytes (spec section 2.2).
const (
	CmdTCP = 0x01
	CmdUDP = 0x02
)

// VersionByte is the protocol version byte the current
// ecosystem sends and accepts: 0 (S0 item 2; the protocol
// page's "test 0 / release 1" wording does not match any
// measured implementation).
const VersionByte = 0x00

// ErrProtocol marks a structurally invalid peer message (bad
// response version byte, truncated response header, ...).
var ErrProtocol = errors.New("vless: protocol violation")

// Config carries the VLESS node parameters the engine consumes
// (spec section 2.3). TLS selects the outer TLS layer
// (security.type=tls); ServerName/ALPN/AllowInsecure apply
// only then, with the semantics pinned by S0 item 9.
type Config struct {
	UUID string
	// Flow is the node's credential.flow. Only the empty
	// string is in v1 scope; any other value is refused with
	// KindUnsupported by NewClient (spec section 1.3), so a
	// misrouted node fails loudly instead of silently losing
	// its Vision semantics.
	Flow string
	// Encryption is the node's credential.encryption. Empty
	// and "none" are the same in-scope value; anything else
	// is refused with KindUnsupported (spec sections 1.3 and
	// 2.3 C-5: an unknown encryption string must NEVER be
	// silently treated as none - that would downgrade a
	// post-quantum-encrypted node to plaintext).
	Encryption string
	TLS        bool
	// UDPEnabled mirrors the node model's udp switch: when
	// false, DialUDP refuses with KindUnsupported (spec
	// section 2.2: udp=false serves TCP only).
	UDPEnabled    bool
	ServerName    string
	ALPN          []string
	AllowInsecure bool
	// RootCAs overrides the system roots for the outer TLS
	// layer. Nil means system roots. Test-only wiring.
	RootCAs *x509.CertPool
	Dialer  *net.Dialer
}

// Client is a VLESS client engine bound to one UUID. It is
// safe for concurrent use; each Dial creates an independent
// connection (VLESS is stateless - there is no session state
// beyond the connection itself).
type Client struct {
	uuid   [16]byte
	cfg    Config
	dialer *net.Dialer
}

// ParseUUID parses a standard UUID string (hyphenated, or a
// bare 32-digit hex string) into its 16 raw bytes - the form
// the request header carries (spec section 2.2: the UUID's
// raw bytes, not its string form).
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	h := strings.ReplaceAll(s, "-", "")
	if len(h) != 32 {
		return out, fmt.Errorf("uuid %q is not a standard UUID", s)
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return out, fmt.Errorf("uuid %q is not a standard UUID", s)
	}
	copy(out[:], b)
	return out, nil
}

// NewClient validates the node parameters and builds a Client.
//
// Error classification (spec section 3.4): a malformed UUID is
// KindInvalidConfig; an out-of-scope flow or a non-none
// encryption string is KindUnsupported - all before any
// network activity, at the validation layer (the S0 item 7
// ruling for this engine: reject early, one Kind on every
// surface).
func NewClient(cfg Config) (*Client, error) {
	uuid, err := ParseUUID(cfg.UUID)
	if err != nil {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "vless.NewClient",
			"vless uuid is not a standard UUID", err)
	}
	if cfg.Flow != "" {
		return nil, kernel.NewError(kernel.KindUnsupported, "vless.NewClient",
			"flow is out of scope for the self-developed engine: "+cfg.Flow, nil)
	}
	if cfg.Encryption != "" && cfg.Encryption != "none" {
		return nil, kernel.NewError(kernel.KindUnsupported, "vless.NewClient",
			"vless encryption is not supported (only empty/none): "+cfg.Encryption, nil)
	}
	d := cfg.Dialer
	if d == nil {
		d = &net.Dialer{}
	}
	return &Client{uuid: uuid, cfg: cfg, dialer: d}, nil
}

// UUID returns the client's 16 raw UUID bytes.
func (c *Client) UUID() [16]byte { return c.uuid }

// encodeAddr encodes the address part of the request header:
// type byte || address bytes (spec section 2.2). The port is
// NOT part of this encoding - in the VLESS header the port
// precedes the address type, the classic trap the vectors pin
// down (same as VMess, opposite of SOCKS5/Trojan). Address
// type numbering: 0x01 IPv4, 0x02 domain (1-byte length
// prefix), 0x03 IPv6.
func encodeAddr(target shadowsocks.Addr) ([]byte, error) {
	var out []byte
	if ip := net.ParseIP(target.Host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, 0x01)
			out = append(out, v4...)
		} else {
			out = append(out, 0x03)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(target.Host) == 0 || len(target.Host) > 255 {
			return nil, kernel.NewError(kernel.KindInvalidConfig, "vless.encodeAddr",
				fmt.Sprintf("domain length %d out of range 1..255", len(target.Host)), nil)
		}
		out = append(out, 0x02, byte(len(target.Host)))
		out = append(out, target.Host...)
	}
	return out, nil
}

// BuildRequestHeader assembles a VLESS request header (spec
// section 2.2): version(1)=0 || UUID(16) || Addons length(1)=0
// || Cmd(1) || Port(2, big-endian) || address type(1) ||
// address. The base form sends no Addons (M=0). It is a pure
// function of its inputs so the frozen vector set can check it
// offline; the vector generator must not import this function
// (spec section 5: independent assembly).
func BuildRequestHeader(uuid []byte, cmd byte, target shadowsocks.Addr) ([]byte, error) {
	if len(uuid) != 16 {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "vless.BuildRequestHeader",
			fmt.Sprintf("uuid must be 16 bytes, got %d", len(uuid)), nil)
	}
	if cmd != CmdTCP && cmd != CmdUDP {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "vless.BuildRequestHeader",
			fmt.Sprintf("unknown vless command 0x%02x", cmd), nil)
	}
	if target.Port < 0 || target.Port > 65535 {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "vless.BuildRequestHeader",
			fmt.Sprintf("port %d out of range 0..65535", target.Port), nil)
	}
	addr, err := encodeAddr(target)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+16+1+1+2+len(addr))
	out = append(out, VersionByte)
	out = append(out, uuid...)
	out = append(out, 0x00) // Addons length M=0: the base form carries no Addons
	out = append(out, cmd)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(target.Port))
	out = append(out, p[:]...)
	return append(out, addr...), nil
}

// ParseResponseHeader consumes and strictly verifies one
// VLESS response header from r (spec sections 2.2 and 3.2):
// the version byte must be 0 and the Addons field - whose
// length byte is authoritative - is skipped by length. This
// strict check is the client side's only protocol-internal
// signal that the peer is a VLESS server at all: a fallbacks
// web site answering a bad-UUID connection produces an HTTP
// response whose first byte ('H', 0x48) fails the version
// check, which is exactly the false-positive trap spec
// section 3.2 writes this predicate against. The check must
// therefore never be relaxed to "some bytes arrived".
func ParseResponseHeader(r io.Reader) error {
	var vb [1]byte
	if _, err := io.ReadFull(r, vb[:]); err != nil {
		return fmt.Errorf("%w: read response version: %v", ErrProtocol, err)
	}
	if vb[0] != VersionByte {
		return fmt.Errorf("%w: response version byte 0x%02x, want 0x%02x", ErrProtocol, vb[0], VersionByte)
	}
	var lb [1]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return fmt.Errorf("%w: read response addons length: %v", ErrProtocol, err)
	}
	if n := int(lb[0]); n > 0 {
		// Skip the Addons by length; their content belongs to
		// out-of-scope surfaces (flow scheduling) and is never
		// interpreted by the base form.
		if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
			return fmt.Errorf("%w: skip response addons (%d bytes): %v", ErrProtocol, n, err)
		}
	}
	return nil
}

// dialRaw establishes the underlying stream to the VLESS
// server: a plain TCP connection, wrapped in TLS when the node
// carries security=tls (spec section 2.2 TLS face).
//
// SNI semantics (S0 item 9): the control group sends NO SNI
// when security.serverName is empty (domain or IP dial host
// alike) and sends an explicit serverName verbatim; ALPN is
// sent only when explicitly configured. This engine matches
// the ALPN rule exactly. For SNI it cannot match the empty
// case with the standard library: crypto/tls requires a
// ServerName (or InsecureSkipVerify) to verify against, so
// the verification name falls back to the dial host - for an
// IP-literal host Go sends no SNI extension (identical wire
// behaviour to the control group), while for a domain dial
// host Go additionally sends SNI=<host>. The divergence is
// confined to that one case and is recorded in the S1 run
// record; certificate verification itself is never weakened.
func (c *Client) dialRaw(ctx context.Context, serverAddr string) (net.Conn, error) {
	raw, err := c.dialer.DialContext(ctx, "tcp", serverAddr)
	if err != nil {
		return nil, kernel.NewError(kernel.KindNetwork, "vless.dial",
			"dial vless server", err)
	}
	if !c.cfg.TLS {
		return raw, nil
	}
	sni := c.cfg.ServerName
	if sni == "" {
		if host, _, err := net.SplitHostPort(serverAddr); err == nil {
			sni = host
		}
	}
	tcfg := &tls.Config{
		ServerName:         sni,
		NextProtos:         append([]string(nil), c.cfg.ALPN...),
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: c.cfg.AllowInsecure, //nolint:gosec // allowInsecure is a node-model field, consumed as-is
	}
	if c.cfg.RootCAs != nil {
		tcfg.RootCAs = c.cfg.RootCAs
	}
	tconn := tls.Client(raw, tcfg)
	if err := tconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, kernel.NewError(kernel.KindHandshakeFailed, "vless.dial",
			"TLS handshake with vless server failed", err)
	}
	return tconn, nil
}

// openStream dials the server and writes the request header
// for target with the given command, returning the live
// stream connection. The header goes out as its own first
// write (S0 item 4: the measured send timing - header alone,
// payload after - which this engine mirrors). A returned
// connection is "header sent", not "authenticated": VLESS has
// no handshake response, so authentication failure surfaces on
// the first read, where the response header is strictly
// verified (see streamConn).
func (c *Client) openStream(ctx context.Context, serverAddr string, cmd byte, target shadowsocks.Addr) (*streamConn, error) {
	header, err := BuildRequestHeader(c.uuid[:], cmd, target)
	if err != nil {
		return nil, err
	}
	conn, err := c.dialRaw(ctx, serverAddr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetWriteDeadline(dl)
	}
	if _, err := conn.Write(header); err != nil {
		_ = conn.Close()
		return nil, kernel.NewError(kernel.KindHandshakeFailed, "vless.openStream",
			"write vless request header", err)
	}
	_ = conn.SetWriteDeadline(time.Time{})
	return newStreamConn(conn), nil
}

// DialTCP connects to the VLESS server at serverAddr
// ("host:port") and returns a plaintext stream connection to
// target through it (Cmd 0x01). After the request header the
// connection is a raw stream: the protocol adds no framing to
// TCP data. Reads verify the response header before yielding
// payload (see streamConn).
func (c *Client) DialTCP(ctx context.Context, serverAddr string, target shadowsocks.Addr) (net.Conn, error) {
	return c.openStream(ctx, serverAddr, CmdTCP, target)
}
