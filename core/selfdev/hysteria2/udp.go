package hysteria2

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"

	"openproxy/core/kernel"
	"openproxy/core/selfdev/quicbase"
	"openproxy/core/selfdev/shadowsocks"
)

// UDP face (spec section 3.2): UDPMessage over QUIC
// datagrams. Measured server behaviour the engine is built
// on (S0 item 8):
//
//   - the single-frame ceiling is a negotiated property of
//     the live connection, not a constant: the sender starts
//     from a conservative fragment chunk and LEARNS the real
//     ceiling from the stack's too-large signal
//     (quicbase.DatagramCeiling), caching it per session;
//   - above the relay's own packet ceiling the servers
//     diverge (A drops silently, B truncates at 4096): those
//     are server properties. This engine fragments honestly
//     and reports send errors; it does not pretend a
//     datagram above a server's ceiling is reliable, and it
//     does not add a reliability layer over an unreliable
//     transport;
//   - sessions have no explicit close in this protocol: the
//     server reclaims idle session mappings (A measured at
//     70s idle), after which the same Session ID is simply a
//     new session. The engine mirrors that: no teardown
//     frame exists to send.
//
// initialFragChunk is the starting payload chunk for
// fragmentation - deliberately below the smallest frame
// ceiling S0 measured (1227 B frame on server A, of which
// the UDPMessage head and QUIC overhead take their share).
const initialFragChunk = 1000

// udpPacket is one completed inbound datagram.
type udpPacket struct {
	payload []byte
	from    shadowsocks.Addr
}

// udpRouter is the per-connection datagram demultiplexer:
// one receive goroutine per QUIC connection, reassembling
// fragments and routing completed packets to the PacketConn
// that owns the Session ID. Unknown Session IDs and
// malformed datagrams are dropped (spec section 5.4: never
// panic, never deliver misaligned).
type udpRouter struct {
	mu   sync.Mutex
	subs map[uint32]chan<- udpPacket
	reas *udpReassembler
	done chan struct{}
}

func newUDPRouter() *udpRouter {
	return &udpRouter{subs: map[uint32]chan<- udpPacket{}, reas: newUDPReassembler(), done: make(chan struct{})}
}

func (r *udpRouter) register(sid uint32, q chan<- udpPacket) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.subs[sid] = q
}

func (r *udpRouter) unregister(sid uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.subs, sid)
}

func (r *udpRouter) run(sess *session) {
	defer close(r.done)
	for {
		d, err := sess.base.ReceiveDatagram(sess.base.Context())
		if err != nil {
			return
		}
		m, err := ParseUDPMessage(d)
		if err != nil {
			continue // malformed return datagram: drop
		}
		payload, addrStr, complete := r.reas.feed(m)
		if !complete {
			continue
		}
		from, err := parseAddrString(addrStr)
		if err != nil {
			continue
		}
		r.mu.Lock()
		q := r.subs[m.SessionID]
		r.mu.Unlock()
		if q == nil {
			continue // not one of this client's live sessions
		}
		select {
		case q <- udpPacket{payload: payload, from: from}:
		default:
			// A stalled consumer must not stall the
			// connection's only receive loop; datagrams
			// are lossy by definition.
		}
	}
}

// PacketConn is one UDP packet session face for the
// forwarding plane: many targets, one Session ID per
// target, all on the client's shared QUIC connection. The
// connection is ensured lazily on first write (DialUDP
// itself performs no network activity beyond validation),
// in the VLESS engine's shape.
type PacketConn struct {
	client     *Client
	serverAddr string
	ctx        context.Context

	mu        sync.Mutex
	sess      *session
	sessions  map[shadowsocks.Addr]uint32
	pktSeq    map[uint32]uint16
	queue     chan udpPacket
	fragChunk int
	deadline  time.Time
	closed    bool
}

var errPacketConnClosed = errors.New("hysteria2: UDP packet session closed")

// DialUDP prepares a UDP packet session to the Hysteria2
// server. When the node model disables UDP it refuses with
// KindUnsupported (spec section 3.4). When the SERVER
// declines UDP (Hysteria-UDP: false at /auth), the refusal
// surfaces at first use, also as KindUnsupported - and TCP
// keeps working on the same node (spec section 5.4: the UDP
// face must fail honestly, never reroute UDP traffic into a
// TCP stream and call it UDP).
func (c *Client) DialUDP(ctx context.Context, serverAddr string) (*PacketConn, error) {
	if !c.cfg.UDPEnabled {
		return nil, kernel.NewError(kernel.KindUnsupported, "hysteria2.DialUDP",
			"node model disables UDP for this node (udp=false)", nil)
	}
	return &PacketConn{
		client: c, serverAddr: serverAddr, ctx: ctx,
		sessions: map[shadowsocks.Addr]uint32{}, pktSeq: map[uint32]uint16{},
		queue: make(chan udpPacket, 256), fragChunk: initialFragChunk,
	}, nil
}

func (p *PacketConn) ensure() (*session, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errPacketConnClosed
	}
	if p.sess != nil && p.sess.base.Context().Err() == nil {
		return p.sess, nil
	}
	// The previous connection died: its session IDs died
	// with it (per-connection ID space). Drop the mappings
	// so new targets get fresh IDs on the new connection;
	// nothing is carried over silently.
	p.sessions = map[shadowsocks.Addr]uint32{}
	p.pktSeq = map[uint32]uint16{}
	sess, err := p.client.ensureSession(p.ctx, p.serverAddr)
	if err != nil {
		return nil, err
	}
	if !sess.udpOK {
		return nil, kernel.NewError(kernel.KindUnsupported, "hysteria2.PacketConn",
			"server declined UDP relay (Hysteria-UDP: false)", nil)
	}
	p.sess = sess
	return sess, nil
}

func (p *PacketConn) sessionFor(sess *session, target shadowsocks.Addr) uint32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if sid, ok := p.sessions[target]; ok {
		return sid
	}
	var raw [4]byte
	var sid uint32
	for {
		if _, err := rand.Read(raw[:]); err != nil {
			sid = uint32(time.Now().UnixNano())
		} else {
			sid = binary.BigEndian.Uint32(raw[:])
		}
		dup := false
		for _, existing := range p.sessions {
			if existing == sid {
				dup = true
			}
		}
		if !dup {
			break
		}
	}
	p.sessions[target] = sid
	sess.router.register(sid, p.queue)
	return sid
}

// WriteTo sends one datagram to target, fragmenting when it
// exceeds the current chunk size. Fragmentation is honest:
// all fragments share one Packet ID with Fragment IDs from
// 0, and if any fragment cannot be sent the error surfaces
// (a partially sent packet is simply lost at the receiver's
// reassembler, which is datagram semantics, not a hidden
// success).
func (p *PacketConn) WriteTo(payload []byte, target shadowsocks.Addr) (int, error) {
	sess, err := p.ensure()
	if err != nil {
		return 0, err
	}
	sid := p.sessionFor(sess, target)
	addr := hostPort(target)

	p.mu.Lock()
	pktID := p.pktSeq[sid]
	p.pktSeq[sid] = pktID + 1
	chunk := p.fragChunk
	p.mu.Unlock()

	for attempt := 0; attempt < 3; attempt++ {
		chunks := splitPayload(payload, chunk)
		if len(chunks) > 255 {
			// Fragment count is one byte. Widen the chunk
			// to fit the count rather than truncating the
			// datagram; the send below will surface the
			// stack's ceiling if the widened chunk cannot
			// fly.
			chunk = (len(payload) + 254) / 255
			chunks = splitPayload(payload, chunk)
		}
		sent := true
		for i, piece := range chunks {
			msg := BuildUDPMessage(sid, pktID, uint8(i), uint8(len(chunks)), addr, piece)
			if err := sess.base.SendDatagram(msg); err != nil {
				if ceiling, ok := quicbase.DatagramCeiling(err); ok {
					// Learn: the frame ceiling minus this
					// message's non-payload bytes is the
					// largest chunk this connection takes.
					overhead := len(msg) - len(piece)
					learned := int(ceiling) - overhead - 8
					if learned >= 64 && learned < chunk {
						p.mu.Lock()
						if learned < p.fragChunk {
							p.fragChunk = learned
						}
						chunk = learned
						p.mu.Unlock()
						sent = false
						break // refragment the whole packet at the learned size
					}
				}
				return 0, kernel.NewError(kernel.KindNetwork, "hysteria2.PacketConn.WriteTo",
					"send UDP datagram", err)
			}
		}
		if sent {
			return len(payload), nil
		}
	}
	return 0, kernel.NewError(kernel.KindNetwork, "hysteria2.PacketConn.WriteTo",
		"datagram exceeds the connection's frame ceiling even after refragmentation", nil)
}

func splitPayload(payload []byte, chunk int) [][]byte {
	if len(payload) == 0 {
		return [][]byte{{}}
	}
	if chunk <= 0 {
		chunk = initialFragChunk
	}
	var out [][]byte
	for off := 0; off < len(payload); off += chunk {
		end := off + chunk
		if end > len(payload) {
			end = len(payload)
		}
		out = append(out, payload[off:end])
	}
	return out
}

// ReadFrom returns the next completed inbound datagram and
// its source address (the return message's address field -
// the relay source, which is not necessarily the target the
// session was opened to; spec section 3.2). Oversize
// datagrams are truncated to the buffer, as a real UDP
// socket does.
func (p *PacketConn) ReadFrom(b []byte) (int, shadowsocks.Addr, error) {
	for {
		p.mu.Lock()
		closed := p.closed
		deadline := p.deadline
		sess := p.sess
		p.mu.Unlock()
		if closed {
			return 0, shadowsocks.Addr{}, errPacketConnClosed
		}
		var timer *time.Timer
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return 0, shadowsocks.Addr{}, errDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timeout = timer.C
		}
		var connDone <-chan struct{}
		if sess != nil {
			connDone = sess.base.Context().Done()
		}
		select {
		case pkt := <-p.queue:
			if timer != nil {
				timer.Stop()
			}
			return copy(b, pkt.payload), pkt.from, nil
		case <-timeout:
			return 0, shadowsocks.Addr{}, errDeadlineExceeded
		case <-connDone:
			return 0, shadowsocks.Addr{}, net.ErrClosed
		case <-time.After(250 * time.Millisecond):
			if timer != nil {
				timer.Stop()
			}
			// Loop: re-check closed/deadline/session state.
		}
	}
}

var errDeadlineExceeded = errors.New("hysteria2: i/o timeout")

// Close ends this packet face: its session IDs are
// unregistered (the protocol has no session teardown to
// send) and the shared QUIC connection is left to the
// client - other faces may still be using it.
func (p *PacketConn) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if p.sess != nil {
		for _, sid := range p.sessions {
			p.sess.router.unregister(sid)
		}
	}
	return nil
}

// SetDeadline sets the read deadline (the packet face has
// no write deadline separate from the connection's own
// behaviour).
func (p *PacketConn) SetDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deadline = t
	return nil
}
