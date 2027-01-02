package selfdev

import (
	"context"
	"net"
	"time"

	"openproxy/core/selfdev/hysteria2"
	"openproxy/core/selfdev/shadowsocks"
	"openproxy/core/selfdev/trojan"
	"openproxy/core/selfdev/vless"
	"openproxy/core/selfdev/vmess"
)

// packetConn is the packet-session shape every self-developed
// engine's UDP path satisfies: datagrams addressed by target,
// replies reported with their responder's address. The
// Shadowsocks and Trojan packet sessions both implement it, so
// the forwarding plane and the DNS resolver serve both engines
// through one interface.
type packetConn interface {
	WriteTo(payload []byte, target shadowsocks.Addr) (int, error)
	ReadFrom(b []byte) (int, shadowsocks.Addr, error)
	Close() error
	SetDeadline(t time.Time) error
}

// engineClient is the outbound face every self-developed engine
// exposes to the forwarding plane: a TCP dial to a target
// through the node, and a UDP packet session to the node.
type engineClient interface {
	DialTCP(ctx context.Context, serverAddr string, target shadowsocks.Addr) (net.Conn, error)
	DialUDP(ctx context.Context, serverAddr string) (packetConn, error)
}

// ssEngine adapts the Shadowsocks client to engineClient. Its
// DialUDP return type is the concrete *shadowsocks.PacketConn,
// which does not literally match the interface's packetConn
// return, hence the wrapper.
type ssEngine struct{ c *shadowsocks.Client }

func (e ssEngine) DialTCP(ctx context.Context, serverAddr string, target shadowsocks.Addr) (net.Conn, error) {
	return e.c.DialTCP(ctx, serverAddr, target)
}

func (e ssEngine) DialUDP(ctx context.Context, serverAddr string) (packetConn, error) {
	return e.c.DialUDP(ctx, serverAddr)
}

// trojanEngine adapts the Trojan client to engineClient, for
// the same return-type reason as ssEngine.
type trojanEngine struct{ c *trojan.Client }

func (e trojanEngine) DialTCP(ctx context.Context, serverAddr string, target shadowsocks.Addr) (net.Conn, error) {
	return e.c.DialTCP(ctx, serverAddr, target)
}

func (e trojanEngine) DialUDP(ctx context.Context, serverAddr string) (packetConn, error) {
	return e.c.DialUDP(ctx, serverAddr)
}

// vmessEngine adapts the VMess client to engineClient, for
// the same return-type reason as ssEngine.
type vmessEngine struct{ c *vmess.Client }

func (e vmessEngine) DialTCP(ctx context.Context, serverAddr string, target shadowsocks.Addr) (net.Conn, error) {
	return e.c.DialTCP(ctx, serverAddr, target)
}

func (e vmessEngine) DialUDP(ctx context.Context, serverAddr string) (packetConn, error) {
	return e.c.DialUDP(ctx, serverAddr)
}

// vlessEngine adapts the VLESS client to engineClient, for
// the same return-type reason as ssEngine.
type vlessEngine struct{ c *vless.Client }

func (e vlessEngine) DialTCP(ctx context.Context, serverAddr string, target shadowsocks.Addr) (net.Conn, error) {
	return e.c.DialTCP(ctx, serverAddr, target)
}

func (e vlessEngine) DialUDP(ctx context.Context, serverAddr string) (packetConn, error) {
	return e.c.DialUDP(ctx, serverAddr)
}

// hy2Engine adapts the Hysteria2 client to engineClient, for
// the same return-type reason as ssEngine. The Hysteria2
// client holds one shared authenticated QUIC connection
// across both faces (the protocol's session model), unlike
// the per-dial engines above.
type hy2Engine struct{ c *hysteria2.Client }

func (e hy2Engine) DialTCP(ctx context.Context, serverAddr string, target shadowsocks.Addr) (net.Conn, error) {
	return e.c.DialTCP(ctx, serverAddr, target)
}

func (e hy2Engine) DialUDP(ctx context.Context, serverAddr string) (packetConn, error) {
	return e.c.DialUDP(ctx, serverAddr)
}
