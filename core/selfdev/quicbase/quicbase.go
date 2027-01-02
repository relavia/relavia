// Package quicbase is the shared self-developed QUIC base
// layer of the QUIC family slices (spec: docs/自研协议路线-05-
// quic家族-hysteria2-tuic.md section 4.1). It is the one new
// infrastructure piece of the K-5 batch: both the Hysteria2
// engine (first slice) and the TUIC engine (second slice)
// ride on it.
//
// The base layer does exactly four things, and nothing else:
//
//  1. dials a QUIC connection with the locked upstream
//     quic-go stack (v0.61.0, spec section 2.3 ruling: the
//     QUIC transport is a mature library, never self-
//     developed - the red line bans inventing cryptography,
//     and QUIC's packet protection IS TLS 1.3 key schedule);
//  2. owns the connection lifecycle (lazy establishment is
//     the engines' business; closing, state and liveness
//     parameters live here);
//  3. hands the engines a uniform stream/datagram face;
//  4. carries the certificate verification and pinning logic
//     both protocols share (spec section 3.4).
//
// It contains NO Hysteria2 or TUIC protocol semantics: it
// does not know what /auth is, and it does not know what a
// command header is. Protocol semantics live in the engines.
//
// 0-RTT is structurally off: the base layer only ever calls
// the ordinary Dial (never DialEarly), and Allow0RTT stays
// false (spec section 1.5: 0-RTT needs a replay argument this
// batch does not make; S0 item 4 measured the control group
// also defaults it off, so there is no divergence to record).
package quicbase

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/quic-go/quic-go"

	"openproxy/core/kernel"
)

// Config carries the TLS-face and transport options both QUIC
// family engines consume (spec section 3.4). The zero value
// is usable: verification on, system roots, SNI derived from
// the dial host.
type Config struct {
	// ServerName is the TLS SNI / verification name. Empty
	// derives it from the dial host (a domain dial host
	// yields SNI=<host>; an IP-literal host yields no SNI -
	// the standard library's behaviour, which S0 item 4
	// measured the control group matching).
	ServerName string
	// ALPN is the negotiated-protocol list, sent verbatim.
	// Empty sends no ALPN. Each engine supplies its own
	// protocol default before calling Dial (Hysteria2: h3;
	// TUIC: empty per S0 item 4).
	ALPN []string
	// AllowInsecure skips certificate chain and host-name
	// verification (the node model's allowInsecure field,
	// consumed as-is). A configured pin is STILL enforced:
	// pinning is an additive check, not a chain substitute
	// (S0 item 11 measured the official Hysteria2 client
	// behaving the same way).
	AllowInsecure bool
	// PinSHA256 is the node's certificatePinSha256 value, in
	// whichever dialect it arrived (see pin.go for the two
	// dialects and the discrimination rule). Empty disables
	// pinning.
	PinSHA256 string
	// RootCAs overrides the system roots. Nil means system
	// roots. Test-only wiring.
	RootCAs *x509.CertPool
	// WrapPacketConn, when set, wraps the UDP packet
	// connection before it is handed to the QUIC transport.
	// This is the obfs hook: Hysteria2's Salamander lives in
	// the hysteria2 package and is injected here, so the
	// base layer stays obfs-agnostic.
	WrapPacketConn func(net.PacketConn) net.PacketConn
	// VerifyPeerCertificate is an ADDITIONAL certificate
	// hook, invoked after the standard verification and the
	// pin check. Nil in production; the differential rigs
	// use it to observe handshake parameters.
	VerifyPeerCertificate func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error
}

// tlsConfig builds the *tls.Config for one dial. The pin, when
// configured, is parsed up front so a malformed pin fails the
// dial as KindInvalidConfig before any packet is sent.
func (cfg Config) tlsConfig(dialHost string) (*tls.Config, error) {
	var pin *pinValue
	if cfg.PinSHA256 != "" {
		p, err := parsePin(cfg.PinSHA256)
		if err != nil {
			return nil, err
		}
		pin = &p
	}
	sni := cfg.ServerName
	if sni == "" {
		sni = dialHost
	}
	tcfg := &tls.Config{
		ServerName:         sni,
		NextProtos:         append([]string(nil), cfg.ALPN...),
		MinVersion:         tls.VersionTLS13,  // QUIC is TLS 1.3 only (RFC 9001)
		InsecureSkipVerify: cfg.AllowInsecure, //nolint:gosec // node-model field, consumed as-is
	}
	if cfg.RootCAs != nil {
		tcfg.RootCAs = cfg.RootCAs
	}
	if pin != nil || cfg.VerifyPeerCertificate != nil {
		tcfg.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if pin != nil {
				if len(rawCerts) == 0 {
					return errors.New("quicbase: pin configured but peer presented no certificate")
				}
				leaf, err := x509.ParseCertificate(rawCerts[0])
				if err != nil {
					return fmt.Errorf("quicbase: parse peer leaf for pin check: %w", err)
				}
				if err := pin.check(leaf); err != nil {
					return err
				}
			}
			if cfg.VerifyPeerCertificate != nil {
				return cfg.VerifyPeerCertificate(rawCerts, verifiedChains)
			}
			return nil
		}
	}
	return tcfg, nil
}

// Conn is one established QUIC connection plus the transport
// that owns its socket. Engines share one Conn per node
// connection (Hysteria2 multiplexes streams and datagrams on
// it; TUIC's whole session model is one connection).
type Conn struct {
	qc  *quic.Conn
	tr  *quic.Transport
	pc  net.PacketConn
	cfg Config
}

// Dial establishes a QUIC connection to serverAddr
// ("host:port"; the host may be a domain, resolved by the
// system resolver through the UDP dial). Certificate
// verification failures surface here, at connection
// establishment - the error layer's first timing class (spec
// section 5.3 layer 4).
func Dial(ctx context.Context, serverAddr string, cfg Config) (*Conn, error) {
	host, _, err := net.SplitHostPort(serverAddr)
	if err != nil {
		return nil, kernel.NewError(kernel.KindInvalidConfig, "quicbase.Dial",
			"server address is not host:port: "+serverAddr, err)
	}
	tcfg, err := cfg.tlsConfig(host)
	if err != nil {
		return nil, err
	}
	raddr, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		return nil, kernel.NewError(kernel.KindNetwork, "quicbase.Dial",
			"resolve QUIC server address", err)
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		return nil, kernel.NewError(kernel.KindNetwork, "quicbase.Dial",
			"open local UDP socket", err)
	}
	var pc net.PacketConn = udpConn
	if cfg.WrapPacketConn != nil {
		pc = cfg.WrapPacketConn(pc)
	}
	tr := &quic.Transport{Conn: pc}
	qcfg := &quic.Config{
		EnableDatagrams: true,
		// The measured server-side idle behaviour the
		// engines must live with (S0 item 8): server A
		// drops a fully silent connection at ~31s of no
		// network activity. A 15s keep-alive period keeps
		// an established connection visibly alive well
		// inside that bound; MaxIdleTimeout 60s matches
		// the value the S0 probes ran with.
		KeepAlivePeriod: 15 * time.Second,
		MaxIdleTimeout:  60 * time.Second,
		Allow0RTT:       false,
	}
	qc, err := tr.Dial(ctx, raddr, tcfg, qcfg)
	if err != nil {
		_ = tr.Close()
		return nil, kernel.NewError(kernel.KindNetwork, "quicbase.Dial",
			"QUIC connection to server failed", err)
	}
	return &Conn{qc: qc, tr: tr, pc: pc, cfg: cfg}, nil
}

// QUIC exposes the raw connection for the one consumer that
// legitimately needs it - the Hysteria2 engine's HTTP/3
// client connection for /auth (spec section 1.5: the auth
// flow rides the library's HTTP/3 module; hand-rolling
// HTTP/3 frames around it would be re-implementing the
// transport). Everything else should use the face below.
func (c *Conn) QUIC() *quic.Conn { return c.qc }

// OpenStreamSync opens one bidirectional stream (Hysteria2
// TCP face; TUIC Connect).
func (c *Conn) OpenStreamSync(ctx context.Context) (*quic.Stream, error) {
	return c.qc.OpenStreamSync(ctx)
}

// OpenUniStreamSync opens one unidirectional stream (TUIC
// Authenticate / Packet-quic / Dissociate).
func (c *Conn) OpenUniStreamSync(ctx context.Context) (*quic.SendStream, error) {
	return c.qc.OpenUniStreamSync(ctx)
}

// SendDatagram sends one RFC 9221 datagram. A payload above
// the negotiated frame ceiling comes back as
// *quic.DatagramTooLargeError carrying the ceiling - see
// DatagramCeiling. Datagrams are unreliable by definition;
// this face adds no reliability theatre on top.
func (c *Conn) SendDatagram(b []byte) error { return c.qc.SendDatagram(b) }

// ReceiveDatagram blocks for the next datagram.
func (c *Conn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return c.qc.ReceiveDatagram(ctx)
}

// DatagramCeiling extracts the negotiated per-frame payload
// ceiling from a SendDatagram error, when the error is the
// stack's too-large signal. The ceiling is a property of the
// live connection (S0 item 8: it differed per server on the
// same rig - 1227 vs 1424 frame bytes), never a constant an
// engine may hard-code.
func DatagramCeiling(err error) (int64, bool) {
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(err, &tooLarge) {
		return tooLarge.MaxDatagramPayloadSize, true
	}
	return 0, false
}

// SupportsDatagrams reports the negotiated RFC 9221 support
// in both directions.
func (c *Conn) SupportsDatagrams() (remote, local bool) {
	st := c.qc.ConnectionState().SupportsDatagrams
	return st.Remote, st.Local
}

// Context is the connection's lifetime context: it ends when
// the connection closes, for any reason.
func (c *Conn) Context() context.Context { return c.qc.Context() }

// Close tears the connection and its socket down.
func (c *Conn) Close() error {
	_ = c.qc.CloseWithError(0, "closed by client")
	return c.tr.Close()
}
