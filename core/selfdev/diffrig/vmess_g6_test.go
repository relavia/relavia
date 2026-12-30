//go:build with_quic && with_utls && with_wireguard

package diffrig

// VMess G6 performance sentinel (docs/自研协议路线-03-vmess.md
// section 4.6 gate G6): loopback throughput >= 70% of control,
// median latency degradation <= 10%, TLS connect sentinel
// degradation <= 15%. Misses are logged, not Fatal (only rig
// breakage is Fatal), matching Trojan G6口径.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"testing"
	"time"

	"openproxy/core/kernel"
	"openproxy/core/selfdev"
	"openproxy/core/singbox"
	"openproxy/core/specnode"
)

func vmessSpecNode(id, serverAddr, uuid, cipher string, mut func(*specnode.Node)) *specnode.Node {
	host, port := hostPort(serverAddr)
	nodeSeq++
	aid := 0
	n := &specnode.Node{
		SchemaVersion: "1.0",
		ID:            fmt.Sprintf("00000000-0000-4000-8000-%012d", nodeSeq),
		Name:          id,
		Protocol:      "vmess",
		Server:        host, Port: port, UDP: true,
		Source: specnode.SourceRef{Kind: "manual", Ref: "diffrig", Authorization: "user-provided"},
		VMess:  &specnode.CredVMess{UUID: uuid, AlterId: &aid, Cipher: cipher},
	}
	if mut != nil {
		mut(n)
	}
	return n
}

func startVMessTLSServerB(t *testing.T, certs *rigCerts) string {
	t.Helper()
	port := freePort(t)
	startBox(t, map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "vmess", "tag": "vm-in-tls",
			"listen": "127.0.0.1", "listen_port": port,
			"users": []any{map[string]any{"uuid": vmessUUID, "alterId": 0}},
			"tls": map[string]any{
				"enabled": true, "server_name": "localhost",
				"certificate_path": certs.certPath, "key_path": certs.keyPath,
			},
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitPort(t, addr)
	return addr
}

func startVMessTLSControlClient(t *testing.T, serverAddr, uuid string) string {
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
				"type": "vmess", "tag": "vm-out",
				"server": host, "server_port": port,
				"uuid": uuid, "security": "aes-128-gcm", "alter_id": 0,
				"tls": map[string]any{"enabled": true, "insecure": true, "server_name": "localhost"},
			},
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "vm-out"},
	})
	addr := fmt.Sprintf("127.0.0.1:%d", cport)
	waitPort(t, addr)
	return addr
}

func TestVMessRigPerfSentinelG6(t *testing.T) {
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	serverAddr := startVMessServerB(t)
	ctx := context.Background()

	// Self-developed plane.
	sb := singbox.New(singbox.Options{})
	comp := selfdev.New(sb, selfdev.Options{Policy: selfdev.PolicySelfdev})
	node := vmessSpecNode("g6-vmess-self", serverAddr, vmessUUID, "aes-128-gcm", nil)
	if err := comp.StartNode(ctx, node, kernel.PlatformOptions{Mode: kernel.ModeManual}); err != nil {
		t.Fatalf("selfdev plane start: %v", err)
	}
	t.Cleanup(func() { _ = comp.Stop(ctx) })
	selfAddr := comp.MixedAddr()

	ctrlAddr := startVMessControlClient(t, serverAddr, vmessUUID, "aes-128-gcm")
	if selfAddr == "" || ctrlAddr == "" {
		t.Fatalf("mixed addrs: self=%q control=%q", selfAddr, ctrlAddr)
	}
	t.Logf("G6 VMess rig: server B sing-box VMess at %s, echo %s, loadavg at start: %s", serverAddr, echoAddr, g6LoadAvg())

	// Throughput: 32 MiB (Trojan lesson: 4 MiB too short / bimodal).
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
	_ = throughput(selfAddr)()
	_ = throughput(ctrlAddr)()
	t.Logf("G6 VMess throughput loadavg before: %s", g6LoadAvg())
	selfTP, ctrlTP := g6Interleaved(t, 15, throughput(selfAddr), throughput(ctrlAddr))
	t.Logf("G6 VMess throughput raw MiB/s self=%v", g6Round(selfTP))
	t.Logf("G6 VMess throughput raw MiB/s control=%v", g6Round(ctrlTP))
	ratio := g6Median(selfTP) / g6Median(ctrlTP)
	t.Logf("G6 VMess throughput median: self=%.1f control=%.1f ratio=%.3f (gate >=0.70), paired-ratio median=%.3f, loadavg after: %s",
		g6Median(selfTP), g6Median(ctrlTP), ratio, g6Median(g6Ratios(selfTP, ctrlTP)), g6LoadAvg())
	if ratio >= 0.70 {
		t.Logf("G6 VMess throughput verdict: PASS (>=0.70)")
	} else {
		t.Logf("G6 VMess throughput verdict: BELOW GATE (>=0.70) - analysis required, not auto-fail per spec")
	}

	// Latency: 64B ping-pong, 31 pairs (Trojan lesson).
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
	t.Logf("G6 VMess latency loadavg before: %s", g6LoadAvg())
	selfLat, ctrlLat := g6Interleaved(t, 31, latency(selfAddr), latency(ctrlAddr))
	t.Logf("G6 VMess latency raw median-RTT ms self=%v", g6Round3(selfLat))
	t.Logf("G6 VMess latency raw median-RTT ms control=%v", g6Round3(ctrlLat))
	latDeg := (g6Median(selfLat)/g6Median(ctrlLat) - 1) * 100
	t.Logf("G6 VMess latency median: self=%.3fms control=%.3fms degradation=%.1f%% (gate <=10%%), paired-ratio median=%.3f, loadavg after: %s",
		g6Median(selfLat), g6Median(ctrlLat), latDeg, g6Median(g6Ratios(selfLat, ctrlLat)), g6LoadAvg())
	if latDeg <= 10 {
		t.Logf("G6 VMess latency verdict: PASS (<=10%%)")
	} else {
		t.Logf("G6 VMess latency verdict: BELOW GATE (<=10%%) - analysis required, not auto-fail per spec")
	}

	// TLS connect sentinel.
	certs := makeRigCerts(t)
	tlsServerAddr := startVMessTLSServerB(t, certs)
	// Self TLS plane.
	sbTLS := singbox.New(singbox.Options{})
	compTLS := selfdev.New(sbTLS, selfdev.Options{Policy: selfdev.PolicySelfdev})
	tlsNode := vmessSpecNode("g6-vmess-tls-self", tlsServerAddr, vmessUUID, "aes-128-gcm", func(n *specnode.Node) {
		n.Security = &specnode.Security{Type: "tls", ServerName: "localhost", AllowInsecure: true}
	})
	if err := compTLS.StartNode(ctx, tlsNode, kernel.PlatformOptions{Mode: kernel.ModeManual}); err != nil {
		t.Fatalf("selfdev TLS plane start: %v", err)
	}
	t.Cleanup(func() { _ = compTLS.Stop(ctx) })
	selfTLSAddr := compTLS.MixedAddr()
	ctrlTLSAddr := startVMessTLSControlClient(t, tlsServerAddr, vmessUUID)
	if selfTLSAddr == "" || ctrlTLSAddr == "" {
		t.Fatalf("TLS mixed addrs: self=%q control=%q", selfTLSAddr, ctrlTLSAddr)
	}
	t.Logf("G6 VMess TLS rig: server B TLS at %s self=%s control=%s", tlsServerAddr, selfTLSAddr, ctrlTLSAddr)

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
	_ = connect(selfTLSAddr)()
	_ = connect(ctrlTLSAddr)()
	t.Logf("G6 VMess tls-connect loadavg before: %s", g6LoadAvg())
	selfConn, ctrlConn := g6Interleaved(t, 25, connect(selfTLSAddr), connect(ctrlTLSAddr))
	t.Logf("G6 VMess tls-connect raw ms self=%v", g6Round3(selfConn))
	t.Logf("G6 VMess tls-connect raw ms control=%v", g6Round3(ctrlConn))
	connDeg := (g6Median(selfConn)/g6Median(ctrlConn) - 1) * 100
	t.Logf("G6 VMess tls-connect median: self=%.3fms control=%.3fms degradation=%.1f%% (gate <=15%%), paired-ratio median=%.3f, loadavg after: %s",
		g6Median(selfConn), g6Median(ctrlConn), connDeg, g6Median(g6Ratios(selfConn, ctrlConn)), g6LoadAvg())
	if connDeg <= 15 {
		t.Logf("G6 VMess tls-connect verdict: PASS (<=15%%)")
	} else {
		t.Logf("G6 VMess tls-connect verdict: BELOW GATE (<=15%%) - analysis required, not auto-fail per spec")
	}
}
