//go:build with_quic && with_utls && with_wireguard

package quics0

// Control-group (sing-box) Hysteria2 legs: item 4 (QUIC/TLS
// baseline), item 5 (fp effect), item 6 (the /auth header
// set the control group actually sends), item 10
// (server_ports hopping), item 11 (pinSHA256 dialect
// discrimination). The observation instruments are the
// recording endpoints in recording_test.go plus plain UDP
// relays; the control group is driven exactly in the own
// adapter's compile shape.

import (
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func hy2Outbound(server string, port int, tlsOpts map[string]any, extra map[string]any) map[string]any {
	tlsBlock := map[string]any{"enabled": true}
	for k, v := range tlsOpts {
		tlsBlock[k] = v
	}
	ob := map[string]any{
		"type":        "hysteria2",
		"server":      server,
		"server_port": port,
		"password":    hy2Auth,
		"tls":         tlsBlock,
	}
	for k, v := range extra {
		ob[k] = v
	}
	return ob
}

func splitAddr(t *testing.T, addr net.Addr) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconvAtoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

// --- items 4 + 5: baseline and fingerprint -------------------------------------

func TestQUICS0ControlBaselineHy2(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	echo := startTCPEcho(t)
	forms := []struct {
		name      string
		server    string // host form for the outbound
		tlsOpts   map[string]any
		useDomain bool
	}{
		{"domain-no-servername", "localhost", map[string]any{"insecure": true}, true},
		{"ip-no-servername", "127.0.0.1", map[string]any{"insecure": true}, false},
		{"ip-explicit-servername", "127.0.0.1", map[string]any{"insecure": true, "server_name": "example.org"}, false},
	}
	for _, f := range forms {
		t.Run(f.name, func(t *testing.T) {
			addr, cap, ln := recordingListener(t, cert)
			rec := newHy2Recording(233, "0")
			acceptLoop(t, ln, cap, serveHy2Recording(t, rec))
			_, port := splitAddr(t, addr)
			server := f.server
			if !f.useDomain {
				server = "127.0.0.1"
			}
			mixed := startControlClient(t, hy2Outbound(server, port, f.tlsOpts, nil))
			// Two sequential connections: the second one
			// exposes resumption behaviour.
			for i := 0; i < 2; i++ {
				conn := socks5Connect(t, mixed, echo)
				got := pattern(1024, 0x71)
				if _, err := conn.Write(got); err != nil {
					t.Fatalf("conn %d write: %v", i, err)
				}
				buf := make([]byte, len(got))
				if _, err := io.ReadFull(conn, buf); err != nil {
					t.Fatalf("conn %d echo: %v", i, err)
				}
				_ = conn.Close()
			}
			hellos := cap.snapshotHellos()
			conns := cap.snapshotConns()
			if len(hellos) == 0 {
				t.Fatal("no ClientHello captured")
			}
			for _, h := range hellos {
				t.Logf("QUICS0-EVIDENCE: hy2 baseline %s: SNI=%q ALPN-offered=%v ciphers=%d curves=%v versions=%v",
					f.name, h.ServerName, h.ALPNOffered, len(h.CipherSuites), h.Curves, h.Versions)
			}
			for _, c := range conns {
				t.Logf("QUICS0-EVIDENCE: hy2 baseline %s: negotiated-ALPN=%q didResume=%v used0RTT=%v datagramsRemote=%v",
					f.name, c.NegotiatedALPN, c.DidResume, c.Used0RTT, c.DatagramsRemote)
			}
		})
	}
}

func TestQUICS0ControlFPHy2(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	echo := startTCPEcho(t)
	run := func(fp string) []helloRecord {
		addr, cap, ln := recordingListener(t, cert)
		rec := newHy2Recording(233, "0")
		acceptLoop(t, ln, cap, serveHy2Recording(t, rec))
		_, port := splitAddr(t, addr)
		tlsOpts := map[string]any{"insecure": true}
		if fp != "" {
			tlsOpts["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		mixed := startControlClient(t, hy2Outbound("127.0.0.1", port, tlsOpts, nil))
		conn, err := socks5ConnectSafe(mixed, echo)
		if err == nil {
			_ = conn.Close()
		}
		return cap.snapshotHellos()
	}
	plain := run("")
	chrome := run("chrome")
	if len(plain) == 0 {
		t.Fatal("missing plain ClientHello capture")
	}
	p := plain[0]
	t.Logf("QUICS0-EVIDENCE: hy2 fp: plain ciphers=%v curves=%v versions=%v", p.CipherSuites, p.Curves, p.Versions)
	if len(chrome) == 0 {
		// Same measured refusal as TUIC: the control
		// group's Hysteria2 outbound rejects uTLS at
		// connection time ("unsupported usage for
		// uTLS"), so no second fingerprint exists
		// in-form; the own compile never emits utls for
		// Hysteria2 either.
		t.Logf("QUICS0-EVIDENCE: hy2 fp: utls chrome leg produced no ClientHello - control group rejects utls for Hysteria2 (unsupported usage), no in-form fingerprint variant exists")
		return
	}
	c := chrome[0]
	same := fmt.Sprintf("%v|%v|%v|%v", p.CipherSuites, p.Curves, p.SignatureAlgo, p.Versions) ==
		fmt.Sprintf("%v|%v|%v|%v", c.CipherSuites, c.Curves, c.SignatureAlgo, c.Versions)
	t.Logf("QUICS0-EVIDENCE: hy2 fp: chrome ciphers=%v curves=%v versions=%v", c.CipherSuites, c.Curves, c.Versions)
	t.Logf("QUICS0-EVIDENCE: hy2 fp: ClientHello identical with and without utls chrome = %v", same)
}

// --- item 6: the control group's /auth header set --------------------------------

func TestQUICS0ControlAuthHeaders(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	echo := startTCPEcho(t)
	for _, ccRX := range []string{"0", "1048576", "auto", ""} {
		name := "ccrx-" + ccRX
		if ccRX == "" {
			name = "ccrx-absent"
		}
		t.Run(name, func(t *testing.T) {
			addr, cap, ln := recordingListener(t, cert)
			rec := newHy2Recording(233, ccRX)
			acceptLoop(t, ln, cap, serveHy2Recording(t, rec))
			_, port := splitAddr(t, addr)
			mixed := startControlClient(t, hy2Outbound("127.0.0.1", port, map[string]any{"insecure": true}, nil))
			conn := socks5Connect(t, mixed, echo)
			payload := pattern(512, 0x72)
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("write: %v", err)
			}
			buf := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Fatalf("echo after 233 (cc-rx %q): %v", ccRX, err)
			}
			_ = conn.Close()
			auths := rec.snapshotAuths()
			if len(auths) == 0 {
				t.Fatal("no /auth request recorded")
			}
			h := auths[0].Headers
			names := make([]string, 0, len(h))
			for k := range h {
				names = append(names, k)
			}
			sort.Strings(names)
			t.Logf("QUICS0-EVIDENCE: hy2 control /auth (server cc-rx %q): Hysteria-Auth present=%v Hysteria-CC-RX=%q Hysteria-Padding len=%d header-names=%v",
				ccRX, h["hysteria-auth"] != "", h["hysteria-cc-rx"], len(h["hysteria-padding"]), names)
		})
	}
	// Negative control: a 200 answer (a masquerade site's
	// shape) must be treated as auth failure.
	addr, cap, ln := recordingListener(t, cert)
	rec := newHy2Recording(200, "")
	acceptLoop(t, ln, cap, serveHy2Recording(t, rec))
	_, port := splitAddr(t, addr)
	mixed := startControlClient(t, hy2Outbound("127.0.0.1", port, map[string]any{"insecure": true}, nil))
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Logf("QUICS0-EVIDENCE: hy2 control /auth status 200: connect failed as required (%v)", r)
			}
		}()
		conn := socks5Connect(t, mixed, echo)
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		_, err := conn.Write(pattern(64, 0x73))
		buf := make([]byte, 64)
		_, rerr := io.ReadFull(conn, buf)
		_ = conn.Close()
		if err == nil && rerr == nil {
			t.Fatal("status 200 was accepted as auth success (echo round trip completed)")
		}
		t.Logf("QUICS0-EVIDENCE: hy2 control /auth status 200: relay failed as required (write err=%v read err=%v)", err, rerr)
	}()
}

// --- item 10: server_ports hopping -------------------------------------------------

type udpRelay struct {
	port     int
	mu       sync.Mutex
	packets  int
	firstAt  time.Duration
	lastAt   time.Duration
	start    time.Time
	clientMu sync.Mutex
	client   *net.UDPAddr
	up       *net.UDPConn
}

func startUDPRelay(t *testing.T, upstream string) *udpRelay {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	dst, err := net.ResolveUDPAddr("udp", upstream)
	if err != nil {
		t.Fatal(err)
	}
	up, err := net.DialUDP("udp", nil, dst)
	if err != nil {
		t.Fatal(err)
	}
	r := &udpRelay{port: pc.LocalAddr().(*net.UDPAddr).Port, start: time.Now(), up: up}
	// client -> server
	go func() {
		buf := make([]byte, 65536)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			r.clientMu.Lock()
			r.client = addr
			r.clientMu.Unlock()
			r.mu.Lock()
			r.packets++
			now := time.Since(r.start)
			if r.firstAt == 0 {
				r.firstAt = now
			}
			r.lastAt = now
			r.mu.Unlock()
			_, _ = up.Write(buf[:n])
		}
	}()
	// server -> client
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := up.Read(buf)
			if err != nil {
				return
			}
			r.clientMu.Lock()
			dst := r.client
			r.clientMu.Unlock()
			if dst != nil {
				_, _ = pc.WriteToUDP(buf[:n], dst)
			}
		}
	}()
	return r
}

func TestQUICS0ControlHopPorts(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	echo := startTCPEcho(t)
	server := startHysteriaB(t, cert, nil)
	// Three consecutive relay ports in front of the one
	// real server.
	var relays []*udpRelay
	base := 0
	for i := 0; i < 3; i++ {
		relays = append(relays, startUDPRelay(t, server))
		if i == 0 {
			base = relays[0].port
		}
	}
	ports := []int{relays[0].port, relays[1].port, relays[2].port}
	// The relays chose ephemeral ports, not consecutive
	// ones; sing-box server_ports takes ranges, so use one
	// relay per declared single port instead: declare each
	// relay port as its own "p:p" entry.
	entries := make([]string, 0, 3)
	for _, p := range ports {
		entries = append(entries, fmt.Sprintf("%d:%d", p, p))
	}
	_ = base
	ob := hy2Outbound("127.0.0.1", ports[0], map[string]any{"insecure": true}, map[string]any{
		"server_ports": entries,
		"hop_interval": "5s",
	})
	mixedPort := freeTCPPort(t)
	ob["tag"] = "out"
	cfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "mixed", "tag": "in",
			"listen": "127.0.0.1", "listen_port": mixedPort,
		}},
		"outbounds": []any{ob, map[string]any{"type": "direct", "tag": "direct"}},
		"route":    map[string]any{"final": "out"},
	}
	instance, err := tryStartBox(cfg)
	observe := 45 * time.Second
	if err != nil {
		t.Logf("QUICS0-EVIDENCE: hop: box with hop_interval=5s rejected (%v); retrying without hop_interval", err)
		delete(ob, "hop_interval")
		instance, err = tryStartBox(cfg)
		if err != nil {
			t.Fatalf("box without hop_interval also rejected: %v", err)
		}
		observe = 75 * time.Second
	}
	defer instance.Close()
	mixed := fmt.Sprintf("127.0.0.1:%d", mixedPort)
	waitTCP(t, mixed)
	// Keep one stream busy for the whole observation
	// window so QUIC packets flow continuously.
	conn := socks5Connect(t, mixed, echo)
	defer conn.Close()
	stop := time.Now().Add(observe)
	i := 0
	for time.Now().Before(stop) {
		i++
		p := pattern(256, byte(0x40+i%20))
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(p); err != nil {
			t.Logf("hop: stream write failed at %v: %v", time.Since(relays[0].start), err)
			break
		}
		buf := make([]byte, len(p))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Logf("hop: stream read failed: %v", err)
			break
		}
		time.Sleep(1500 * time.Millisecond)
	}
	active := 0
	for _, r := range relays {
		r.mu.Lock()
		t.Logf("QUICS0-EVIDENCE: hop: relay port %d packets=%d first=%v last=%v", r.port, r.packets, r.firstAt.Round(time.Second), r.lastAt.Round(time.Second))
		if r.packets > 0 {
			active++
		}
		r.mu.Unlock()
	}
	t.Logf("QUICS0-EVIDENCE: hop: %d of 3 declared ports carried traffic in %v", active, observe)
	if active < 2 {
		t.Fatalf("port hopping not observed: only %d port(s) carried traffic", active)
	}
}

// --- item 11: pinSHA256 discrimination --------------------------------------------

func TestQUICS0ControlPinHy2(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	echo := startTCPEcho(t)
	server := startHysteriaB(t, cert, nil)
	_, port := splitAddr(t, mustUDPAddr(t, server))
	forms := []struct {
		name    string
		pin     string
		wantOK  bool
		comment string
	}{
		{"spki-base64", cert.SPKIB64, true, "sing-box lineage form"},
		{"der-base64", cert.DERB64, false, "DER hash in base64 clothing"},
		{"der-hex-colon", cert.DERHexColon, false, "Hysteria native form fed to the control group"},
		{"spki-base64-wrong", strings.Repeat("A", 43) + "=", false, "well-formed but wrong SPKI pin"},
	}
	for _, f := range forms {
		t.Run(f.name, func(t *testing.T) {
			mixed, err := tryStartControlClient(t, hy2Outbound("127.0.0.1", port, map[string]any{
				"certificate_public_key_sha256": []string{f.pin},
			}, nil))
			ok := false
			note := ""
			if err != nil {
				// A form the config schema cannot even
				// express is a discrimination result,
				// not a rig failure.
				note = fmt.Sprintf(" (config rejected: %v)", err)
			} else {
				waitTCP(t, mixed)
				ok = echoOnce(t, mixed, echo)
			}
			t.Logf("QUICS0-EVIDENCE: pin control hy2 %s (%s): relay ok=%v expected=%v%s", f.name, f.comment, ok, f.wantOK, note)
			// Only the two forms whose verdict is not
			// itself the question under test are asserted:
			// the documented sing-box form must pass, and
			// a wrong pin must fail (otherwise the whole
			// leg proves nothing). The DER forms' outcomes
			// ARE the discrimination result and are logged.
			if f.name == "spki-base64" && !ok {
				t.Fatal("documented SPKI base64 pin rejected by control group")
			}
			if f.name == "spki-base64-wrong" && ok {
				t.Fatal("wrong pin accepted by control group - pin leg is meaningless")
			}
		})
	}
}

func mustUDPAddr(t *testing.T, addr string) net.Addr {
	t.Helper()
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// echoOnce reports whether one socks TCP echo round trip
// through the control client succeeds.
func echoOnce(t *testing.T, mixed, echo string) bool {
	t.Helper()
	conn, err := socks5ConnectSafe(mixed, echo)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	p := pattern(512, 0x74)
	if _, err := conn.Write(p); err != nil {
		return false
	}
	buf := make([]byte, len(p))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return false
	}
	return string(buf) == string(p)
}

// socks5ConnectSafe is socks5Connect without the testing.T
// fatal path (failures are the measured outcome in the pin
// and congestion legs).
func socks5ConnectSafe(mixedAddr, target string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconvAtoi(portStr)
	if err != nil {
		return nil, err
	}
	c, err := net.DialTimeout("tcp", mixedAddr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (net.Conn, error) {
		_ = c.Close()
		return nil, e
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fail(err)
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil || rep[1] != 0x00 {
		return fail(fmt.Errorf("greeting %v %v", rep, err))
	}
	req := []byte{0x05, 0x01, 0x00}
	ip := net.ParseIP(host)
	switch {
	case ip != nil && ip.To4() != nil:
		req = append(req, 0x01)
		req = append(req, ip.To4()...)
	case ip != nil:
		req = append(req, 0x04)
		req = append(req, ip.To16()...)
	default:
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var pb [2]byte
	pb[0] = byte(port >> 8)
	pb[1] = byte(port)
	req = append(req, pb[:]...)
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return fail(err)
	}
	if head[1] != 0x00 {
		return fail(fmt.Errorf("socks rep=%d", head[1]))
	}
	switch head[3] {
	case 0x01:
		_, err = io.CopyN(io.Discard, c, 6)
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err == nil {
			_, err = io.CopyN(io.Discard, c, int64(lb[0])+2)
		}
	case 0x04:
		_, err = io.CopyN(io.Discard, c, 18)
	}
	if err != nil {
		return fail(err)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// TestQUICS0Hy2OfficialClientPin runs the official hysteria
// binary in client mode against server A to discriminate
// the native pinSHA256 dialect (item 11, other side).
func TestQUICS0Hy2OfficialClientPin(t *testing.T) {
	requireUDP(t)
	// The official client verifies the certificate chain
	// even with pinSHA256 set (first supplement run), so
	// the server presents a CA-signed leaf and the client
	// process trusts the rig CA via SSL_CERT_FILE.
	caFile, cert := makeCAAndLeaf(t)
	echo := startTCPEcho(t)
	server := startHysteriaA(t, cert, "")
	bin := findBinary(t, "RELAVIA_HYSTERIA", "hysteria")
	forms := []struct {
		name   string
		pin    string
		wantOK bool
	}{
		{"der-hex-colon", cert.DERHexColon, true},
		{"der-hex", cert.DERHex, false},
		{"spki-base64", cert.SPKIB64, false},
		{"der-hex-colon-wrong", wrongColonPin(cert.DERHexColon), false},
	}
	for _, f := range forms {
		t.Run(f.name, func(t *testing.T) {
			socksPort := freeTCPPort(t)
			cfg := fmt.Sprintf(`server: %s
auth: %s
tls:
  sni: localhost
  pinSHA256: %s
socks5:
  listen: 127.0.0.1:%d
`, server, hy2Auth, f.pin, socksPort)
			confPath := writeConf(t, "hy2-client.yaml", cfg)
			runCmdEnv(t, bin, []string{"SSL_CERT_FILE=" + caFile}, "client", "-c", confPath)
			mixed := fmt.Sprintf("127.0.0.1:%d", socksPort)
			// A rejected pin makes the client exit before
			// its socks port ever opens - that IS the
			// verdict for those forms, so poll gently
			// instead of fataling on the missing port.
			ok := false
			for i := 0; i < 8 && !ok; i++ {
				ok = echoOnce(t, mixed, echo)
				if !ok {
					time.Sleep(750 * time.Millisecond)
				}
			}
			t.Logf("QUICS0-EVIDENCE: pin official hy2 client %s: relay ok=%v want=%v", f.name, ok, f.wantOK)
			if f.name == "der-hex-colon" && !ok {
				t.Fatalf("native pin form (openssl fingerprint) rejected by official client")
			}
			if f.name == "der-hex-colon-wrong" && ok {
				t.Fatalf("wrong native pin accepted by official client - pin leg is meaningless")
			}
		})
	}
}

// wrongColonPin returns a well-formed colon-hex pin that
// differs from the given one in the first byte.
func wrongColonPin(pin string) string {
	if strings.HasPrefix(pin, "00:") {
		return "FF:" + pin[3:]
	}
	return "00:" + pin[3:]
}
