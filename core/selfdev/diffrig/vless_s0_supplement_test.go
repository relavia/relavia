//go:build with_quic && with_utls && with_wireguard

package diffrig

// VLESS S0 supplement rig (spec: docs/自研协议路线-04-vless.md
// section 6, S0 report items 1 and 10). The S0 pass verified
// the native Cmd=0x02 header acceptance at three inbounds and
// the own-adapter code facts, but two legs could not close in
// the local sandbox (it blocks server-side raw UDP sendto and
// rewrites non-loopback traffic): the UDP round trip itself,
// and the control group's behaviour toward a plaintext VLESS
// server at a non-loopback address. Both legs live here so CI
// (an unrestricted Linux runner) closes them with log
// evidence, exactly like the VMess S0 item 6 return leg.
//
// The client below is a rig-local raw-byte assembly written
// from the protocol page (request header layout, 2-byte
// big-endian length framing counting the payload itself); it
// shares no code with any engine (there is no VLESS engine
// yet — S1 has not started) or with the control group.
// Servers: A = Xray-core v26.12.22 (black-box binary, located
// via RELAVIA_XRAY or PATH; the version and SHA2-256 are
// locked by the S0 report item 11), B = a sing-box VLESS
// inbound via the rig's startBox. The control group is the
// sing-box VLESS outbound driven through a local mixed
// inbound, mirroring the VMess rig.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openproxy/core/selfdev/shadowsocks"
)

const (
	vlessUUID      = "40732040-0000-4000-8000-000000000002"
	vlessCmdTCP    = 0x01
	vlessCmdUDP    = 0x02
	vlessRespHdrLn = 2 // version byte + addons length byte
)

// --- servers --------------------------------------------------------

func findXray(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("RELAVIA_XRAY"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
		t.Fatalf("RELAVIA_XRAY=%s does not exist", p)
	}
	p, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("xray binary not found (set RELAVIA_XRAY): server A legs skip")
	}
	return p
}

// startXrayVLESS starts server A (Xray-core) with a plaintext
// VLESS inbound (decryption none, raw tcp) and a freedom
// outbound, listening on the given address ("127.0.0.1" for
// the loopback legs, "0.0.0.0" for the non-loopback leg).
//
// The freedom outbound carries an explicit no-condition
// firewall allow rule: Xray v26's Direct/freedom has a
// documented default safety policy (Project X docs, Direct
// outbound page) under which traffic arriving from a VLESS
// inbound is blocked toward private and reserved IP ranges
// unless an allow rule matches. This rig hit the policy in
// two stages: CI run 52888719325 was blackholed at dial time
// ("target blocked by a firewall rule") until a loopback
// allow rule was added; with the loopback-only rule the TCP
// legs and the UDP dial then passed, but no UDP echo frame
// ever returned (runs 52889980404-52895635530) — the same
// docs state that Direct also checks individual UDP packets
// in both directions and drops blocked packets silently, so
// a scoped rule that matches at dial time can still leave
// the per-packet checks on the default policy. The
// documented way to restore pre-policy behaviour is a
// no-condition allow rule; this server is test-only and
// dials nothing but rig-local targets, so it carries exactly
// that. The server logs at debug level for the same reason
// as server B: its session lines are the closing evidence in
// the CI log.
func startXrayVLESS(t *testing.T, listen string) string {
	t.Helper()
	bin := findXray(t)
	port := freePort(t)
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "debug"},
		"inbounds": []any{map[string]any{
			"listen": listen, "port": port, "protocol": "vless",
			"settings": map[string]any{
				"clients":    []any{map[string]any{"id": vlessUUID}},
				"decryption": "none",
			},
			"streamSettings": map[string]any{"network": "tcp"},
		}},
		"outbounds": []any{map[string]any{
			"protocol": "freedom",
			"settings": map[string]any{
				"firewall": []any{map[string]any{
					"action": "allow",
				}},
			},
		}},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "xray.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "-c", path)
	var logBuf bytes.Buffer
	cmd.Stdout = &logBuf
	cmd.Stderr = &logBuf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			// Only the tail: at debug level the full log would
			// swamp the CI annotation that carries it.
			lines := strings.Split(strings.TrimRight(logBuf.String(), "\n"), "\n")
			if len(lines) > 30 {
				lines = lines[len(lines)-30:]
			}
			t.Logf("xray log (tail):\n%s", strings.Join(lines, "\n"))
		}
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitPort(t, addr)
	return addr
}

// startVLESSServerB starts server B: a sing-box VLESS inbound
// with a direct outbound, listening on the given address.
// The box logs at info level (unlike the other rigs' error
// level): this supplement rig's closing evidence is the CI
// log, and server B's own session lines are part of it.
func startVLESSServerB(t *testing.T, listen string) string {
	t.Helper()
	port := freePort(t)
	startBox(t, map[string]any{
		"log": map[string]any{"level": "info"},
		"inbounds": []any{map[string]any{
			"type": "vless", "tag": "vl-in",
			"listen": listen, "listen_port": port,
			"users": []any{map[string]any{"uuid": vlessUUID}},
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitPort(t, addr)
	return addr
}

// --- raw-byte client --------------------------------------------------

func vlessUUIDBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := hex.DecodeString(strings.ReplaceAll(vlessUUID, "-", ""))
	if err != nil || len(raw) != 16 {
		t.Fatalf("bad test UUID: %v", err)
	}
	return raw
}

// vlessHeader assembles the request header from the protocol
// page: version(1)=0, UUID(16), addons length(1)=0, command(1),
// port(2, big-endian, before the address), address (type byte +
// bytes; IPv4=0x01, domain=0x02 with 1-byte length, IPv6=0x03).
func vlessHeader(t *testing.T, cmd byte, target shadowsocks.Addr) []byte {
	t.Helper()
	hdr := []byte{0x00}
	hdr = append(hdr, vlessUUIDBytes(t)...)
	hdr = append(hdr, 0x00, cmd)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(target.Port))
	hdr = append(hdr, pb[:]...)
	ip := net.ParseIP(target.Host)
	switch {
	case ip != nil && ip.To4() != nil:
		hdr = append(hdr, 0x01)
		hdr = append(hdr, ip.To4()...)
	case ip != nil:
		hdr = append(hdr, 0x03)
		hdr = append(hdr, ip.To16()...)
	default:
		if len(target.Host) > 255 {
			t.Fatalf("domain too long: %q", target.Host)
		}
		hdr = append(hdr, 0x02, byte(len(target.Host)))
		hdr = append(hdr, target.Host...)
	}
	return hdr
}

// dialVLESSRaw opens a TCP connection to the server and writes
// the request header as its own first write (the asymmetric
// send timing recorded by S0 item 4).
func dialVLESSRaw(t *testing.T, serverAddr string, cmd byte, target shadowsocks.Addr) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", serverAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", serverAddr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Write(vlessHeader(t, cmd, target)); err != nil {
		t.Fatalf("write request header: %v", err)
	}
	return conn
}

// readVLESSResponseHeader reads and checks the 2-byte response
// header (version, addons length) and skips any addons bytes.
func readVLESSResponseHeader(t *testing.T, conn net.Conn) {
	t.Helper()
	hdr := make([]byte, vlessRespHdrLn)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		t.Fatalf("read response header: %v", err)
	}
	if hdr[0] != 0x00 {
		t.Fatalf("response version byte = %#x, want 0x00", hdr[0])
	}
	if hdr[1] != 0x00 {
		// Basic form: addons are empty in every S0 sample. Skip
		// by length per spec, but record the surprise loudly.
		t.Logf("response addons length = %d, want 0 (basic form); skipping by length", hdr[1])
		if _, err := io.CopyN(io.Discard, conn, int64(hdr[1])); err != nil {
			t.Fatalf("skip response addons: %v", err)
		}
	}
}

// writeUDPFrame writes one native Cmd=0x02 datagram frame:
// 2-byte big-endian length counting the payload itself. The
// frame goes out as a single write, the way real clients emit
// one packet: server B's packet reader is segment-sensitive
// (CI run 52889980404: when the length prefix and the payload
// arrived as separate writes it closed the session with
// "packet upload closed: short buffer"), so split writes are
// a rig artefact, not a protocol statement. The sensitivity
// itself is recorded in the S0 supplement write-up.
func writeUDPFrame(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	if len(payload) > 0xFFFF {
		t.Fatalf("payload %d exceeds the 2-byte frame length", len(payload))
	}
	frame := make([]byte, 2, 2+len(payload))
	binary.BigEndian.PutUint16(frame, uint16(len(payload)))
	frame = append(frame, payload...)
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write frame (%d payload bytes): %v", len(payload), err)
	}
}

// readUDPFrame reads one response datagram frame. The native
// form carries no per-packet address: the frame is length +
// payload only, and the source is by construction the session
// target from the request header.
func readUDPFrame(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	var lb [2]byte
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		t.Fatalf("read frame length: %v", err)
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(conn, payload); err != nil {
			t.Fatalf("read frame payload (%d bytes): %v", n, err)
		}
	}
	return payload
}

// --- S0 item 1: UDP round trip ----------------------------------------

// recordingUDPEcho is this rig's own UDP echo target: like
// the shared udpEchoServer, but it logs every datagram it
// receives, so the CI log shows whether a server's forward
// path actually delivered the packet (the shared helper's
// silent echo cannot distinguish a forward-path break from a
// return-path break). It performs the same availability
// probe: in an environment where plain UDP loopback does not
// work it reports not-ok and the legs skip to CI.
func recordingUDPEcho(t *testing.T) (string, bool) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Logf("vless-s0: UDP echo listen failed (%v) - legs skip here and run in CI", err)
		return "", false
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			t.Logf("echo target: received %d bytes from %s", n, addr)
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	addr := pc.LocalAddr().String()
	probe, err := net.Dial("udp", addr)
	if err != nil {
		return "", false
	}
	defer probe.Close()
	_ = probe.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := probe.Write([]byte("vless-s0-udp-probe")); err != nil {
		t.Logf("vless-s0: UDP probe write failed (%v) - legs skip here and run in CI", err)
		return "", false
	}
	buf := make([]byte, 64)
	if _, err := probe.Read(buf); err != nil {
		t.Logf("vless-s0: UDP probe read failed (%v) - legs skip here and run in CI", err)
		return "", false
	}
	return addr, true
}

// TestVLESSS0UDPRoundtripA and TestVLESSS0UDPRoundtripB close
// S0 item 1's open tail against server A (Xray) and server B
// (sing-box) respectively: full native Cmd=0x02 round trips —
// return framing, per-packet source presentation (none: the
// session target is the only source identity), empty
// datagram behaviour, and the single-packet size range. They
// are separate top-level tests (not subtests) so a focused CI
// run can carry one server's evidence on its own.
func TestVLESSS0UDPRoundtripA(t *testing.T) {
	echoAddr, ok := recordingUDPEcho(t)
	if !ok {
		t.Skip("UDP loopback unavailable in this environment - item 1 return leg runs in CI")
	}
	// Server A's asserted ladder extends to 8190/8191:
	// its return ceiling is known to sit below 8192
	// (run 52897196714: an 8192 datagram was delivered to
	// the target but its echo never returned), and the
	// pass/fail line of an asserted size is the one piece
	// of evidence a green CI run surfaces — the recorded
	// probes below stay invisible in a passing log.
	vlessS0RoundtripBody(t, "server A (xray)", startXrayVLESS(t, "127.0.0.1"), parseAddr(t, echoAddr), []int{1, 512, 4096, 8190, 8191})
}

func TestVLESSS0UDPRoundtripB(t *testing.T) {
	echoAddr, ok := recordingUDPEcho(t)
	if !ok {
		t.Skip("UDP loopback unavailable in this environment - item 1 return leg runs in CI")
	}
	vlessS0RoundtripBody(t, "server B (sing-box)", startVLESSServerB(t, "127.0.0.1"), parseAddr(t, echoAddr), []int{1, 512, 4096, 8192})
}

func vlessS0RoundtripBody(t *testing.T, srvName, serverAddr string, echoTarget shadowsocks.Addr, ladder []int) {
	srv := struct{ name string }{name: srvName}
	{
		// Every read gets its own short deadline, refreshed
		// per operation: a stall anywhere is a bounded,
		// attributable event in the log, never a silent
		// 30-second hole.
		conn := dialVLESSRaw(t, serverAddr, vlessCmdUDP, echoTarget)

		// Asserted size ladder: every datagram must come
		// back byte-identical as exactly one frame. The
		// first frame is written before the response
		// header is read: per S0 item 4 the server sends
		// the response header merged with its first data
		// write, so reading it first could wait forever.
		// The ladder is per-server (parameter): the sizes
		// each server is asserted to round-trip; the
		// boundary sizes above it are measured by the
		// probes below, because the two servers'
		// ceilings differ and item 1 asks what each
		// ceiling is.
		for i, size := range ladder {
			payload := pattern(size, byte(0xB0+size%13))
			writeUDPFrame(t, conn, payload)
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if i == 0 {
				readVLESSResponseHeader(t, conn)
			}
			got := readUDPFrame(t, conn)
			if !bytes.Equal(got, payload) {
				t.Fatalf("%s size %d: echo mismatch (got %d bytes)", srv.name, size, len(got))
			}
			t.Logf("%s size %d: echo round trip OK", srv.name, size)
		}

		// Several datagrams written before any read must
		// come back as separate frames, in order, intact.
		batch := [][]byte{pattern(100, 0xC1), pattern(200, 0xC2), pattern(300, 0xC3)}
		for _, p := range batch {
			writeUDPFrame(t, conn, p)
		}
		for i, p := range batch {
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			got := readUDPFrame(t, conn)
			if !bytes.Equal(got, p) {
				t.Fatalf("%s batch %d: echo mismatch (got %d bytes, want %d)", srv.name, i, len(got), len(p))
			}
		}
		t.Logf("%s batch: 3 datagrams returned as 3 frames in order", srv.name)

		// Empty datagram: behaviour is measured, not
		// presumed — a zero-length frame may or may not be
		// forwarded/echoed, but the session must survive
		// and carry the next datagram.
		writeUDPFrame(t, conn, nil)
		probe := pattern(512, 0xD1)
		writeUDPFrame(t, conn, probe)
		emptyEchoes := 0
		for {
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			got := readUDPFrame(t, conn)
			if len(got) == 0 {
				emptyEchoes++
				continue
			}
			if !bytes.Equal(got, probe) {
				t.Fatalf("%s after empty datagram: echo mismatch (got %d bytes)", srv.name, len(got))
			}
			break
		}
		t.Logf("%s empty datagram: %d zero-length frame(s) echoed; session survived", srv.name, emptyEchoes)
		_ = conn.Close()

		// Boundary probes, one fresh session per size so
		// a poisoned session cannot contaminate the next
		// measurement. Outcomes are recorded, not
		// asserted: echoed intact / returned short /
		// nothing returned are the three answers a server
		// can give at and above its packet ceiling, and
		// item 1 asks which server gives which. Known
		// landmarks going in (measured): server B's
		// upload reader accepts 16384 and closes the
		// session at 16385 ("short buffer", local
		// bisection); server B's return path answered a
		// 16384 datagram with a 16382-byte frame and no
		// second frame (CI run 52892040625) — truncation,
		// not segmentation. Server A forwards an 8192
		// datagram to the target (the recording echo
		// logged its arrival, CI run 52897196714) but the
		// 8192 echo never comes back, while 512 round-
		// trips — a return-path ceiling at or below 8192
		// (8192 minus the 2-byte frame length = 8190 is
		// the standing hypothesis); the 8190/8192 probes
		// below bisect it.
		for _, size := range []int{8190, 8192, 16382, 16384, 32768} {
			payload := pattern(size, byte(0xE0+size%7))
			pc := dialVLESSRaw(t, serverAddr, vlessCmdUDP, echoTarget)
			writeUDPFrame(t, pc, payload)
			_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
			hdr := make([]byte, vlessRespHdrLn)
			if _, err := io.ReadFull(pc, hdr); err != nil {
				t.Logf("%s probe %d: no response header (%v)", srv.name, size, err)
				_ = pc.Close()
				continue
			}
			var lb [2]byte
			if _, err := io.ReadFull(pc, lb[:]); err != nil {
				t.Logf("%s probe %d: response header received, no return frame (%v)", srv.name, size, err)
				_ = pc.Close()
				continue
			}
			n := int(binary.BigEndian.Uint16(lb[:]))
			got := make([]byte, n)
			if _, err := io.ReadFull(pc, got); err != nil {
				t.Logf("%s probe %d: return frame length %d but payload unreadable (%v)", srv.name, size, n, err)
				_ = pc.Close()
				continue
			}
			switch {
			case n == size && bytes.Equal(got, payload):
				t.Logf("%s probe %d: echoed intact", srv.name, size)
			case n < size && bytes.Equal(got, payload[:n]):
				t.Logf("%s probe %d: return frame truncated to %d bytes (prefix intact, no second frame read)", srv.name, size, n)
			default:
				t.Logf("%s probe %d: return frame length %d, content differs", srv.name, size, n)
			}
			_ = pc.Close()
		}

		// After all probes the server must still serve a
		// fresh session end to end.
		fresh := dialVLESSRaw(t, serverAddr, vlessCmdUDP, echoTarget)
		_ = fresh.SetDeadline(time.Now().Add(10 * time.Second))
		p := pattern(512, 0xE2)
		writeUDPFrame(t, fresh, p)
		readVLESSResponseHeader(t, fresh)
		if got := readUDPFrame(t, fresh); !bytes.Equal(got, p) {
			t.Fatalf("%s fresh session after boundary probes: echo mismatch", srv.name)
		}
		t.Logf("%s fresh session after boundary probes: OK", srv.name)
	}
}

// --- S0 item 10: plaintext server at a non-loopback address -----------

// nonLoopbackAddrs returns the candidate server addresses for
// the item 10 leg: the CI-provided public-form alias
// (RELAVIA_VLESS_PUBADDR, a global-unicast documentation-range
// address bound to the runner's loopback interface) when set,
// plus the first non-loopback IPv4 interface address.
func nonLoopbackAddrs(t *testing.T) []string {
	t.Helper()
	var out []string
	if a := os.Getenv("RELAVIA_VLESS_PUBADDR"); a != "" {
		if ip := net.ParseIP(a); ip != nil && ip.To4() != nil {
			out = append(out, a)
		} else {
			t.Fatalf("RELAVIA_VLESS_PUBADDR=%q is not an IPv4 address", a)
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.To4() == nil || ip.IsLoopback() {
				continue
			}
			s := ip.String()
			dup := false
			for _, o := range out {
				if o == s {
					dup = true
				}
			}
			if !dup {
				out = append(out, s)
			}
		}
	}
	return out
}

// startVLESSControlClient starts the control group: a sing-box
// mixed inbound whose outbound is a plaintext VLESS client
// (the own adapter's compile shape: type/uuid only, no tls)
// to the server at pubAddr:port.
func startVLESSControlClient(t *testing.T, serverAddr string) string {
	t.Helper()
	host, port := hostPort(serverAddr)
	cport := freePort(t)
	startBox(t, map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "mixed", "tag": "in",
			"listen": "127.0.0.1", "listen_port": cport,
		}},
		"outbounds": []any{
			map[string]any{
				"type": "vless", "tag": "vl-out",
				"server": host, "server_port": port,
				"uuid": vlessUUID,
			},
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "vl-out"},
	})
	addr := fmt.Sprintf("127.0.0.1:%d", cport)
	waitPort(t, addr)
	return addr
}

// TestVLESSS0PlaintextNonLoopback closes S0 item 10's open
// tail: does the control group connect to a plaintext
// (security=none) VLESS server addressed by a non-loopback,
// public-form address, or does it refuse/warn like the Xray
// client precedent noted in the S0 report? The own adapter's
// code contains no address-based restriction (S0 code fact);
// this leg is the on-the-wire witness. A raw-client TCP leg
// to the same server isolates the server side.
func TestVLESSS0PlaintextNonLoopback(t *testing.T) {
	candidates := nonLoopbackAddrs(t)
	if len(candidates) == 0 {
		t.Skip("no non-loopback IPv4 address in this environment - item 10 leg needs CI or a real LAN")
	}
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	for _, pub := range candidates {
		ip := net.ParseIP(pub)
		t.Logf("candidate server address %s: loopback=%v private=%v globalUnicast=%v",
			pub, ip.IsLoopback(), ip.IsPrivate(), ip.IsGlobalUnicast())
		for _, srv := range []struct {
			name string
			addr string // loopback form of the same server
		}{
			{"server A (xray)", startXrayVLESS(t, "0.0.0.0")},
			{"server B (sing-box)", startVLESSServerB(t, "0.0.0.0")},
		} {
			_, port := hostPort(srv.addr)
			pubAddr := fmt.Sprintf("%s:%d", pub, port)
			t.Run(fmt.Sprintf("%s via %s", srv.name, pub), func(t *testing.T) {
				// Server-side witness: the raw client speaks
				// plaintext VLESS (Cmd=0x01) to the server at
				// its non-loopback address.
				raw := dialVLESSRaw(t, pubAddr, vlessCmdTCP, echoTarget)
				_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
				ping := pattern(4096, 0xF1)
				if _, err := raw.Write(ping); err != nil {
					t.Fatalf("raw write: %v", err)
				}
				readVLESSResponseHeader(t, raw)
				got := make([]byte, len(ping))
				if _, err := io.ReadFull(raw, got); err != nil {
					t.Fatalf("raw echo read: %v", err)
				}
				if !bytes.Equal(got, ping) {
					t.Fatalf("raw echo corrupted via %s", pubAddr)
				}
				_ = raw.Close()

				// The item itself: the control group (sing-box
				// outbound, own compile shape) toward the same
				// plaintext server at the same address.
				mixed := startVLESSControlClient(t, pubAddr)
				conn := socks5Connect(t, mixed, echoTarget)
				got2 := echoRoundTrip(t, conn, pattern(8192, 0xF2))
				_ = conn.Close()
				if !bytes.Equal(got2, pattern(8192, 0xF2)) {
					t.Fatalf("control-group echo corrupted via %s", pubAddr)
				}
				t.Logf("control group: plaintext VLESS to %s (%s) connected and echoed - no address-based refusal", srv.name, pubAddr)
			})
		}
	}
}
