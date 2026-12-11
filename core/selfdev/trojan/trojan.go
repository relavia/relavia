// Package trojan is the project's self-developed Trojan client
// engine (spec: docs/自研协议路线-02-trojan.md). It implements
// the client outbound for the v1 scope of spec section 1.2 -
// raw/tcp direct TLS, TCP CONNECT and UDP ASSOCIATE - behind
// plain Go interfaces, so the composite adapter in core/selfdev
// can route Trojan nodes to it while sing-box remains the
// fallback backend and differential control group.
//
// Cryptography is assembled exclusively from vetted primitives
// (Go standard library crypto/tls and SHA224 from crypto/sha256).
// Per the spec's red line (section 0), no cryptographic primitive
// is implemented in this package; only protocol framing (request
// header assembly, UDP packet framing) and session management
// are. The password never goes on the wire: only its SHA224 hex
// digest does, and it is never logged.
//
// Credentials are passwords (spec 9.1): they are never logged,
// and test values in this package's tests are TEST-ONLY.
package trojan

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"time"

	"openproxy/core/kernel"
	"openproxy/core/selfdev/shadowsocks"
)

// Command bytes (spec section 2.2).
const (
	CmdConnect      = 0x01
	CmdUDPAssociate = 0x03
)

// ErrProtocol marks a structurally invalid peer message (bad
// address type, truncated packet, length/payload mismatch, ...).
var ErrProtocol = errors.New("trojan: protocol violation")

// Config carries the Trojan node parameters the engine consumes
// (spec section 2.3). ServerName is the TLS SNI / verification
// name; empty means "use the dial host", i.e. tls.Dial
// semantics - measured 2026-12-11: crypto/tls refuses a
// handshake with neither ServerName nor InsecureSkipVerify set,
// so there is no "send no SNI and still verify" mode in the
// standard library. The control group's SNI default (what
// sing-box sends when its adapter leaves server_name unset) is
// a separate measurement, recorded in the S1 run record, not
// assumed here.
type Config struct {
	Password      string
	ServerName    string
	ALPN          []string
	AllowInsecure bool
	// RootCAs overrides the system roots. Nil means system
	// roots. Test-only wiring: the node model carries no CA
	// field, so production always passes nil.
	RootCAs *x509.CertPool
	Dialer  *net.Dialer
}

// Client is a Trojan client engine bound to one credential and
// TLS profile. It is safe for concurrent use; each Dial creates
// independent session state.
type Client struct {
	password string
	authHex  string
	cfg      Config
	dialer   *net.Dialer
}

// NewClient validates the credential and builds a Client.
//
// Error classification (spec 3.4): an empty password is
// KindInvalidConfig, before any network activity.
func NewClient(cfg Config) (*Client, error) {
	if cfg.Password == "" {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "trojan.NewClient",
			"trojan password is empty", nil)
	}
	d := cfg.Dialer
	if d == nil {
		d = &net.Dialer{}
	}
	return &Client{password: cfg.Password, authHex: AuthHex(cfg.Password), cfg: cfg, dialer: d}, nil
}

// AuthHex returns the on-wire authentication string for a
// password: the lowercase hex encoding of its SHA224 digest
// (spec section 2.2). The digest input is the password's raw
// UTF-8 bytes.
func AuthHex(password string) string {
	sum := sha256.Sum224([]byte(password))
	return hex.EncodeToString(sum[:])
}

// Auth returns the client's precomputed authentication string.
func (c *Client) Auth() string { return c.authHex }

// encodeAddr encodes a target in SOCKS5 address form
// (ATYP || address || port u16be), the address encoding Trojan
// shares with SOCKS5 (spec section 2.2).
func encodeAddr(target shadowsocks.Addr) ([]byte, error) {
	if target.Port < 0 || target.Port > 65535 {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "trojan.encodeAddr",
			fmt.Sprintf("port %d out of range 0..65535", target.Port), nil)
	}
	var out []byte
	if ip := net.ParseIP(target.Host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, 0x01)
			out = append(out, v4...)
		} else {
			out = append(out, 0x04)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(target.Host) == 0 || len(target.Host) > 255 {
			return nil, kernel.NewError(kernel.KindInvalidConfig, "trojan.encodeAddr",
				fmt.Sprintf("domain length %d out of range 1..255", len(target.Host)), nil)
		}
		out = append(out, 0x03, byte(len(target.Host)))
		out = append(out, target.Host...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(target.Port))
	return append(out, p[:]...), nil
}

// BuildRequestHeader assembles a Trojan request header
// (spec section 2.2): auth hex + CRLF + CMD + address + CRLF.
// It is a pure function of its inputs so the frozen vector set
// can check it offline; the vector generator must not import
// this function (spec section 5: independent assembly).
func BuildRequestHeader(authHex string, cmd byte, target shadowsocks.Addr) ([]byte, error) {
	if cmd != CmdConnect && cmd != CmdUDPAssociate {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "trojan.BuildRequestHeader",
			fmt.Sprintf("unknown trojan command 0x%02x", cmd), nil)
	}
	addr, err := encodeAddr(target)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(authHex)+2+1+len(addr)+2)
	out = append(out, authHex...)
	out = append(out, 0x0D, 0x0A, cmd)
	out = append(out, addr...)
	out = append(out, 0x0D, 0x0A)
	return out, nil
}

// tlsConfig builds the TLS client config for one dial. The SNI
// is cfg.ServerName when set, otherwise the dial host (domain
// name, or IP literal - for which Go sends no SNI field and
// verifies against the IP SANs, per stdlib behaviour measured
// 2026-12-11).
func (c *Client) tlsConfig(serverAddr string) *tls.Config {
	sni := c.cfg.ServerName
	if sni == "" {
		host, _, err := net.SplitHostPort(serverAddr)
		if err == nil {
			sni = host
		}
	}
	cfg := &tls.Config{
		ServerName:         sni,
		NextProtos:         append([]string(nil), c.cfg.ALPN...),
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: c.cfg.AllowInsecure, //nolint:gosec // allowInsecure is a node-model field, consumed as-is
	}
	if c.cfg.RootCAs != nil {
		cfg.RootCAs = c.cfg.RootCAs
	}
	return cfg
}

// dialTLS establishes the TCP connection and TLS handshake to
// the Trojan server. TLS failure is KindHandshakeFailed; TCP
// dial failure is KindNetwork.
func (c *Client) dialTLS(ctx context.Context, serverAddr string) (*tls.Conn, error) {
	raw, err := c.dialer.DialContext(ctx, "tcp", serverAddr)
	if err != nil {
		return nil, kernel.NewError(kernel.KindNetwork, "trojan.dialTLS",
			"dial trojan server", err)
	}
	tconn := tls.Client(raw, c.tlsConfig(serverAddr))
	if err := tconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, kernel.NewError(kernel.KindHandshakeFailed, "trojan.dialTLS",
			"TLS handshake with trojan server failed", err)
	}
	return tconn, nil
}

// DialTCP connects to the Trojan server at serverAddr
// ("host:port") and returns a plaintext stream connection to
// target through it. The request header is written during the
// dial; there is no handshake response in the Trojan protocol,
// so a returned connection is "TLS up + header sent", not
// "authenticated" - authentication failure is unobservable
// until probe traffic is answered (spec section 2.2, fallback
// boundary).
func (c *Client) DialTCP(ctx context.Context, serverAddr string, target shadowsocks.Addr) (net.Conn, error) {
	tconn, err := c.dialTLS(ctx, serverAddr)
	if err != nil {
		return nil, err
	}
	header, err := BuildRequestHeader(c.authHex, CmdConnect, target)
	if err != nil {
		_ = tconn.Close()
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = tconn.SetWriteDeadline(dl)
	}
	if _, err := tconn.Write(header); err != nil {
		_ = tconn.Close()
		return nil, kernel.NewError(kernel.KindHandshakeFailed, "trojan.DialTCP",
			"write trojan request header", err)
	}
	_ = tconn.SetWriteDeadline(time.Time{})
	return tconn, nil
}
