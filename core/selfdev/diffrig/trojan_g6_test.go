//go:build with_quic && with_utls && with_wireguard

package diffrig

// Trojan G6 performance sentinel (docs/自研协议路线-02-trojan.md
// section 4.6): loopback throughput >= 70% of the control group,
// median latency degradation <= 10%, and a TLS connect sentinel
// (same server, median connect time degradation <= 15%). A miss
// is not an automatic failure per the spec; it requires cause
// analysis in the run record, so this test logs every raw sample
// and the verdicts but only fails on rig breakage (corrupt echo,
// dial failure), matching the Shadowsocks G6 sentinel口径.
//
// Method, and why it differs from the Shadowsocks rig where it
// does: both groups are measured at the data-plane level through
// their mixed SOCKS inbound against the SAME trojan-go server A
// and the same echo target, so neither side gets a free hop.
// Samples are interleaved in alternating order (self,control /
// control,self) and judged on medians, because this machine has
// 1.5 shared CPUs and other projects build on it; a blocked
// (all-self-then-all-control) schedule would let a load change
// masquerade as an implementation difference. Load average is
// logged per phase so a polluted run is visible in the record.
//
// The TLS sentinel cannot isolate the control group's TLS
// handshake (sing-box is a black box here, and its code is never
// read by this project), so it measures the observable the user
// feels: SOCKS CONNECT start to first echoed byte. That includes
// the local SOCKS exchange, the TLS handshake, the Trojan header
// and the server's target dial, identically for both groups;
// the TLS handshake dominates it on loopback. The self-developed
// engine sets no ClientSessionCache, so every self connection is
// a full handshake; whether the control group resumes sessions
// is its own stack behaviour and is part of what is measured.

import (
	"bytes"
	"context"
	"io"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"openproxy/core/kernel"
	"openproxy/core/selfdev"
	"openproxy/core/singbox"
)

func g6Median(vals []float64) float64 {
	s := append([]float64(nil), vals...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

func g6LoadAvg() string {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return "unknown"
	}
	f := strings.Fields(string(b))
	if len(f) >= 3 {
		return strings.Join(f[:3], " ")
	}
	return strings.TrimSpace(string(b))
}

// g6Interleaved runs measure for both groups in alternating
// order and returns the raw samples per group.
func g6Interleaved(t *testing.T, rounds int, self, ctrl func() float64) (selfVals, ctrlVals []float64) {
	t.Helper()
	for i := 0; i < rounds; i++ {
		if i%2 == 0 {
			selfVals = append(selfVals, self())
			ctrlVals = append(ctrlVals, ctrl())
		} else {
			ctrlVals = append(ctrlVals, ctrl())
			selfVals = append(selfVals, self())
		}
	}
	return selfVals, ctrlVals
}

func TestTrojanRigPerfSentinelG6(t *testing.T) {
	certs := makeRigCerts(t)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	serverAddr := startTrojanGo(t, trojanGoOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost"})
	ctx := context.Background()

	// Self-developed plane (composite adapter, selfdev gear).
	sb := singbox.New(singbox.Options{})
	comp := selfdev.New(sb, selfdev.Options{Policy: selfdev.PolicySelfdev})
	node := trojanSpecNode("g6-self", serverAddr, trojanTestPassword, nil)
	node.UDP = true
	if err := comp.StartNode(ctx, node, kernel.PlatformOptions{Mode: kernel.ModeManual}); err != nil {
		t.Fatalf("selfdev plane start: %v", err)
	}
	t.Cleanup(func() { _ = comp.Stop(ctx) })
	selfAddr := comp.MixedAddr()

	// Control plane (sing-box adapter itself, same node shape).
	sbCtrl := singbox.New(singbox.Options{})
	nodeCtrl := trojanSpecNode("g6-control", serverAddr, trojanTestPassword, nil)
	nodeCtrl.UDP = true
	if err := sbCtrl.StartNode(ctx, nodeCtrl, kernel.PlatformOptions{Mode: kernel.ModeManual}); err != nil {
		t.Fatalf("control plane start: %v", err)
	}
	t.Cleanup(func() { _ = sbCtrl.Stop(ctx) })
	ctrlAddr := sbCtrl.MixedAddr()
	if selfAddr == "" || ctrlAddr == "" {
		t.Fatalf("mixed addrs: self=%q control=%q", selfAddr, ctrlAddr)
	}
	t.Logf("G6 rig: server A trojan-go at %s, echo %s, loadavg at start: %s", serverAddr, echoAddr, g6LoadAvg())

	// --- throughput: 32 MiB echo, fresh connection per sample.
	// The Shadowsocks rig used 4 MiB; a first Trojan probe at
	// 4 MiB showed why that is too short here: each sample lasted
	// ~11 ms and the self group went bimodal by run order
	// (271-455 MiB/s going first, 76-88 going second) under the
	// shared-CPU quota. 32 MiB keeps each sample in the hundreds
	// of milliseconds so quota periods average out. ---
	payload := pattern(32<<20, 0x77)
	throughput := func(mixed string) func() float64 {
		return func() float64 {
			conn := socks5Connect(t, mixed, echoTarget)
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
			start := time.Now()
			go func() { _, _ = conn.Write(payload) }()
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("throughput echo: %v", err)
			}
			elapsed := time.Since(start)
			if !bytes.Equal(got, payload) {
				t.Fatalf("throughput echo corrupted")
			}
			return float64(len(payload)) / elapsed.Seconds() / (1 << 20)
		}
	}
	_ = throughput(selfAddr)() // warmup, uncounted
	_ = throughput(ctrlAddr)()
	t.Logf("G6 throughput loadavg before: %s", g6LoadAvg())
	selfTP, ctrlTP := g6Interleaved(t, 15, throughput(selfAddr), throughput(ctrlAddr))
	t.Logf("G6 throughput raw MiB/s self=%v", g6Round(selfTP))
	t.Logf("G6 throughput raw MiB/s control=%v", g6Round(ctrlTP))
	t.Logf("G6 throughput median: self=%.1f control=%.1f ratio=%.3f (gate >=0.70), paired-ratio median=%.3f, loadavg after: %s",
		g6Median(selfTP), g6Median(ctrlTP), g6Median(selfTP)/g6Median(ctrlTP), g6Median(g6Ratios(selfTP, ctrlTP)), g6LoadAvg())

	// --- latency: median 64 B ping-pong RTT on an established
	// connection, one connection per sample ---
	latency := func(mixed string) func() float64 {
		return func() float64 {
			conn := socks5Connect(t, mixed, echoTarget)
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
			msg := pattern(64, 0x42)
			buf := make([]byte, len(msg))
			var rtts []float64
			for i := 0; i < 50; i++ {
				start := time.Now()
				if _, err := conn.Write(msg); err != nil {
					t.Fatalf("latency write: %v", err)
				}
				if _, err := io.ReadFull(conn, buf); err != nil {
					t.Fatalf("latency read: %v", err)
				}
				rtts = append(rtts, float64(time.Since(start).Microseconds())/1000)
			}
			if !bytes.Equal(buf, msg) {
				t.Fatalf("latency echo corrupted")
			}
			return g6Median(rtts)
		}
	}
	t.Logf("G6 latency loadavg before: %s", g6LoadAvg())
	// 31 pairs, not 7: the first CI run (49977919568) gave a
	// 7-sample median degradation of 57.0% (0.079 vs 0.050 ms)
	// while the paired-ratio median was 1.026 - at tens of
	// microseconds per RTT, 7 connection medians cannot carry a
	// 10% line. More pairs, same gate and same statistic.
	selfLat, ctrlLat := g6Interleaved(t, 31, latency(selfAddr), latency(ctrlAddr))
	t.Logf("G6 latency raw median-RTT ms self=%v", g6Round3(selfLat))
	t.Logf("G6 latency raw median-RTT ms control=%v", g6Round3(ctrlLat))
	t.Logf("G6 latency median: self=%.3fms control=%.3fms degradation=%.1f%% (gate <=10%%), paired-ratio median=%.3f, loadavg after: %s",
		g6Median(selfLat), g6Median(ctrlLat), (g6Median(selfLat)/g6Median(ctrlLat)-1)*100, g6Median(g6Ratios(selfLat, ctrlLat)), g6LoadAvg())

	// --- TLS connect sentinel: CONNECT start to first echoed
	// byte, fresh connection per sample ---
	connect := func(mixed string) func() float64 {
		return func() float64 {
			start := time.Now()
			conn := socks5Connect(t, mixed, echoTarget)
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
			if _, err := conn.Write([]byte{0x5a}); err != nil {
				t.Fatalf("connect write: %v", err)
			}
			buf := make([]byte, 1)
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Fatalf("connect first byte: %v", err)
			}
			elapsed := float64(time.Since(start).Microseconds()) / 1000
			if buf[0] != 0x5a {
				t.Fatalf("connect echo corrupted: %x", buf)
			}
			return elapsed
		}
	}
	_ = connect(selfAddr)() // warmup, uncounted
	_ = connect(ctrlAddr)()
	t.Logf("G6 tls-connect loadavg before: %s", g6LoadAvg())
	selfConn, ctrlConn := g6Interleaved(t, 25, connect(selfAddr), connect(ctrlAddr))
	t.Logf("G6 tls-connect raw ms self=%v", g6Round3(selfConn))
	t.Logf("G6 tls-connect raw ms control=%v", g6Round3(ctrlConn))
	t.Logf("G6 tls-connect median: self=%.3fms control=%.3fms degradation=%.1f%% (gate <=15%%), paired-ratio median=%.3f, loadavg after: %s",
		g6Median(selfConn), g6Median(ctrlConn), (g6Median(selfConn)/g6Median(ctrlConn)-1)*100, g6Median(g6Ratios(selfConn, ctrlConn)), g6LoadAvg())

}

func g6Ratios(a, b []float64) []float64 {
	out := make([]float64, len(a))
	for i := range a {
		out[i] = a[i] / b[i]
	}
	return out
}

func g6Round(vals []float64) []float64 {
	out := make([]float64, len(vals))
	for i, v := range vals {
		out[i] = float64(int(v*10+0.5)) / 10
	}
	return out
}

func g6Round3(vals []float64) []float64 {
	out := make([]float64, len(vals))
	for i, v := range vals {
		out[i] = float64(int(v*1000+0.5)) / 1000
	}
	return out
}
