//go:build with_quic && with_utls && with_wireguard

package quics0

// Control-group (sing-box) TUIC legs: item 3 (congestion
// values' actual acceptance), items 4/5 (TUIC baseline and
// fp effect, via the recording TUIC endpoint), item 15
// (the control group's default UDP relay form), item 17
// (Heartbeat behaviour). Driven in the own adapter's
// compile shape.

import (
	"fmt"
	"net"
	"testing"
	"time"
)

func tuicOutbound(server string, port int, tlsOpts map[string]any, extra map[string]any) map[string]any {
	tlsBlock := map[string]any{"enabled": true}
	for k, v := range tlsOpts {
		tlsBlock[k] = v
	}
	ob := map[string]any{
		"type":        "tuic",
		"server":      server,
		"server_port": port,
		"uuid":        tuicUUIDStr,
		"password":    tuicPass,
		"tls":         tlsBlock,
	}
	for k, v := range extra {
		ob[k] = v
	}
	return ob
}

// --- item 3: congestion_control acceptance ------------------------------------------

func TestQUICS0TUICCongestion(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	// Non-loopback target: server A rejects loopback
	// relay targets by default (measured on CI).
	echo := startTCPEchoOn(t, "")
	servers := []struct {
		name string
		addr string
	}{
		{"A-itsusinn", startTuicA(t, cert)},
		{"B-singbox", startTuicB(t, cert)},
	}
	for _, srv := range servers {
		_, port := splitAddr(t, mustUDPAddr(t, srv.addr))
		for _, cc := range []string{"", "cubic", "new_reno", "bbr"} {
			name := cc
			if name == "" {
				name = "unset"
			}
			t.Run(srv.name+"/"+name, func(t *testing.T) {
				extra := map[string]any{}
				if cc != "" {
					extra["congestion_control"] = cc
				}
				tlsOpts := map[string]any{"insecure": true}
				if srv.name == "A-itsusinn" {
					// The control group offers no ALPN
					// by default and server A as
					// configured (alpn ["h3"]) refuses
					// that ("peer doesn't support any
					// known protocol", first CI run);
					// the model's own alpn field is the
					// in-form remedy and is orthogonal
					// to the value under test here.
					tlsOpts["alpn"] = []string{"h3"}
				}
				mixed := startControlClient(t, tuicOutbound("127.0.0.1", port, tlsOpts, extra))
				ok := echoOnce(t, mixed, echo)
				t.Logf("QUICS0-EVIDENCE: tuic congestion %q vs %s: control relay ok=%v", cc, srv.name, ok)
				if !ok {
					t.Fatalf("congestion_control %q not accepted/effective vs %s (relay failed)", cc, srv.name)
				}
			})
		}
	}
}

// --- items 4/5: TUIC baseline + fp -----------------------------------------------------

func TestQUICS0ControlBaselineTuic(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	_, echoAddr := startRecordingUDPEcho(t)
	forms := []struct {
		name    string
		server  string
		tlsOpts map[string]any
	}{
		{"domain-no-servername", "localhost", map[string]any{"insecure": true}},
		{"ip-no-servername", "127.0.0.1", map[string]any{"insecure": true}},
		{"ip-explicit-servername", "127.0.0.1", map[string]any{"insecure": true, "server_name": "example.org"}},
		{"ip-disable-sni", "127.0.0.1", map[string]any{"insecure": true, "server_name": "example.org", "disable_sni": true}},
	}
	for _, f := range forms {
		t.Run(f.name, func(t *testing.T) {
			addr, cap, ln := recordingListener(t, cert)
			rec := newTuicRecording(echoAddr)
			acceptLoop(t, ln, cap, serveTuicRecording(t, rec))
			_, port := splitAddr(t, addr)
			mixed := startControlClient(t, tuicOutbound(f.server, port, f.tlsOpts, nil))
			// One UDP packet (establishes the TUIC
			// session and exercises the relay) and one
			// TCP connect through the recording server.
			relay := socks5UDPAssociate(t, mixed)
			payload := pattern(300, 0x75)
			if err := relay.Send(echoAddr, payload); err != nil {
				t.Fatalf("socks udp send: %v", err)
			}
			got, _, err := relay.Recv(10 * time.Second)
			if err != nil {
				t.Fatalf("socks udp recv: %v", err)
			}
			if string(got) != string(payload) {
				t.Fatalf("socks udp echo mismatch")
			}
			hellos := cap.snapshotHellos()
			conns := cap.snapshotConns()
			if len(hellos) == 0 {
				t.Fatal("no ClientHello captured")
			}
			for _, h := range hellos {
				t.Logf("QUICS0-EVIDENCE: tuic baseline %s: SNI=%q ALPN-offered=%v ciphers=%d curves=%v versions=%v",
					f.name, h.ServerName, h.ALPNOffered, len(h.CipherSuites), h.Curves, h.Versions)
			}
			for _, c := range conns {
				t.Logf("QUICS0-EVIDENCE: tuic baseline %s: negotiated-ALPN=%q didResume=%v used0RTT=%v datagramsRemote=%v",
					f.name, c.NegotiatedALPN, c.DidResume, c.Used0RTT, c.DatagramsRemote)
			}
		})
	}
}

func TestQUICS0ControlFPTuic(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	_, echoAddr := startRecordingUDPEcho(t)
	run := func(fp string) []helloRecord {
		addr, cap, ln := recordingListener(t, cert)
		rec := newTuicRecording(echoAddr)
		acceptLoop(t, ln, cap, serveTuicRecording(t, rec))
		_, port := splitAddr(t, addr)
		tlsOpts := map[string]any{"insecure": true}
		if fp != "" {
			tlsOpts["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		mixed := startControlClient(t, tuicOutbound("127.0.0.1", port, tlsOpts, nil))
		relay := socks5UDPAssociate(t, mixed)
		_ = relay.Send(echoAddr, pattern(64, 0x76))
		_, _, _ = relay.Recv(10 * time.Second)
		return cap.snapshotHellos()
	}
	plain := run("")
	chrome := run("chrome")
	if len(plain) == 0 {
		t.Fatal("missing plain ClientHello capture")
	}
	p := plain[0]
	t.Logf("QUICS0-EVIDENCE: tuic fp: plain ciphers=%v curves=%v versions=%v", p.CipherSuites, p.Curves, p.Versions)
	if len(chrome) == 0 {
		// Measured on CI: the control group's TUIC
		// outbound refuses uTLS outright ("unsupported
		// usage for uTLS" at connection time), so no
		// second fingerprint exists in-form to compare
		// against - the fp question for TUIC is vacuous
		// on the control side, and the own compile never
		// emits utls for TUIC either.
		t.Logf("QUICS0-EVIDENCE: tuic fp: utls chrome leg produced no ClientHello - control group rejects utls for TUIC (unsupported usage), no in-form fingerprint variant exists")
		return
	}
	c := chrome[0]
	same := fmt.Sprintf("%v|%v|%v|%v", p.CipherSuites, p.Curves, p.SignatureAlgo, p.Versions) ==
		fmt.Sprintf("%v|%v|%v|%v", c.CipherSuites, c.Curves, c.SignatureAlgo, c.Versions)
	t.Logf("QUICS0-EVIDENCE: tuic fp: chrome ciphers=%v curves=%v versions=%v", c.CipherSuites, c.Curves, c.Versions)
	t.Logf("QUICS0-EVIDENCE: tuic fp: ClientHello identical with and without utls chrome = %v", same)
}

// --- item 15: control group's relay-form default ---------------------------------------

func TestQUICS0TUICControlRelayForm(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	_, echoAddr := startRecordingUDPEcho(t)
	forms := []struct {
		name string
		mode string // "" = model field empty (compile emits nothing)
	}{
		{"unset", ""},
		{"native", "native"},
		{"quic", "quic"},
	}
	for _, f := range forms {
		t.Run(f.name, func(t *testing.T) {
			addr, cap, ln := recordingListener(t, cert)
			rec := newTuicRecording(echoAddr)
			acceptLoop(t, ln, cap, serveTuicRecording(t, rec))
			_, port := splitAddr(t, addr)
			extra := map[string]any{}
			if f.mode != "" {
				extra["udp_relay_mode"] = f.mode
			}
			mixed := startControlClient(t, tuicOutbound("127.0.0.1", port, map[string]any{"insecure": true}, extra))
			relay := socks5UDPAssociate(t, mixed)
			payload := pattern(300, 0x77)
			if err := relay.Send(echoAddr, payload); err != nil {
				t.Fatalf("socks udp send: %v", err)
			}
			got, _, err := relay.Recv(10 * time.Second)
			if err != nil {
				t.Fatalf("socks udp recv (%s): %v", f.name, err)
			}
			if string(got) != string(payload) {
				t.Fatalf("socks udp echo mismatch (%s)", f.name)
			}
			pkts := rec.snapshotPackets()
			if len(pkts) == 0 {
				t.Fatal("recording server saw no packet")
			}
			t.Logf("QUICS0-EVIDENCE: tuic control relay form %s: first packet channel=%s (packets recorded: %d)",
				f.name, pkts[0].Channel, len(pkts))
		})
	}
}

// --- item 17: control group Heartbeat -----------------------------------------------------

func TestQUICS0TUICHeartbeat(t *testing.T) {
	requireUDP(t)
	cert := makeCert(t)
	_, echoAddr := startRecordingUDPEcho(t)
	addr, cap, ln := recordingListener(t, cert)
	rec := newTuicRecording(echoAddr)
	acceptLoop(t, ln, cap, serveTuicRecording(t, rec))
	_, port := splitAddr(t, addr)
	mixed := startControlClient(t, tuicOutbound("127.0.0.1", port, map[string]any{"insecure": true}, nil))
	relay := socks5UDPAssociate(t, mixed)
	if err := relay.Send(echoAddr, pattern(200, 0x78)); err != nil {
		t.Fatalf("socks udp send: %v", err)
	}
	if _, _, err := relay.Recv(10 * time.Second); err != nil {
		t.Fatalf("socks udp recv: %v", err)
	}
	// Observe for up to 100s with the association active;
	// a second packet at 50s keeps the task "ongoing" in
	// case the first association idled out.
	secondSent := false
	deadline := time.Now().Add(100 * time.Second)
	for time.Now().Before(deadline) {
		hbs := rec.snapshotHeartbeats()
		if len(hbs) >= 2 {
			break
		}
		if !secondSent && time.Since(rec.start) > 50*time.Second {
			_ = relay.Send(echoAddr, pattern(200, 0x79))
			_, _, _ = relay.Recv(5 * time.Second)
			secondSent = true
		}
		time.Sleep(2 * time.Second)
	}
	hbs := rec.snapshotHeartbeats()
	for i, hb := range hbs {
		t.Logf("QUICS0-EVIDENCE: tuic heartbeat #%d at %v after recording start", i+1, hb.Round(time.Millisecond))
	}
	if len(hbs) == 0 {
		t.Logf("QUICS0-EVIDENCE: tuic heartbeat: none observed in 100s with an active UDP association")
	} else if len(hbs) >= 2 {
		t.Logf("QUICS0-EVIDENCE: tuic heartbeat interval approx %v", (hbs[1] - hbs[0]).Round(time.Millisecond))
	}
	_ = net.ParseIP
}
