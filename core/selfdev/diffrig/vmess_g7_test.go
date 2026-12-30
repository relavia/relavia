//go:build with_quic && with_utls && with_wireguard

package diffrig

// VMess G7 fallback drill (docs/自研协议路线-03-vmess.md gate G7).

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"openproxy/core/specnode"
)

func TestVMessRigFallbackDrillG7(t *testing.T) {
	probe := startMarkerProbe(t)
	dead := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	assertPinnedTwice := func(t *testing.T, name string, node *specnode.Node, reason string) {
		t.Helper()
		logs := &g7Logs{}
		comp := g7Comp(probe, logs)
		for attempt := 1; attempt <= 2; attempt++ {
			logs.reset()
			res, err := comp.TestHandshakeNode(context.Background(), node)
			if err != nil {
				t.Fatalf("attempt %d: Go error %v (auto fallback must be a result, not an error)", attempt, err)
			}
			if res.OK {
				t.Fatalf("attempt %d: dead server probe reported success", attempt)
			}
			joined := logs.joined()
			if strings.Contains(joined, "backend=selfdev") {
				t.Fatalf("attempt %d: %s node touched selfdev:\n%s", attempt, name, joined)
			}
			if !strings.Contains(joined, "backend=sing-box") || !strings.Contains(joined, reason) {
				t.Fatalf("attempt %d: routing record missing backend or reason %q:\n%s", attempt, reason, joined)
			}
			t.Logf("G7 VMess %s attempt %d: %s", name, attempt, joined)
		}
	}

	t.Run("legacy-alterId-pinned", func(t *testing.T) {
		node := vmessSpecNode("g7-vmess-legacy", dead, vmessUUID, "aes-128-gcm", func(n *specnode.Node) {
			aid := 64
			n.VMess.AlterId = &aid
		})
		assertPinnedTwice(t, "legacy alterId", node, "legacy alterId (MD5 authentication) is out of scope")
	})

	t.Run("zero-cipher-pinned", func(t *testing.T) {
		node := vmessSpecNode("g7-vmess-zero", dead, vmessUUID, "zero", nil)
		assertPinnedTwice(t, "zero cipher", node, "cipher zero is out of scope")
	})

	t.Run("transport-out-of-scope-pinned", func(t *testing.T) {
		shapes := []struct {
			name string
			tr   *specnode.Transport
		}{
			{"ws", &specnode.Transport{Type: "ws", Path: "/ws"}},
			{"grpc", &specnode.Transport{Type: "grpc", ServiceName: "gun"}},
			{"http", &specnode.Transport{Type: "http", Path: "/"}},
			{"httpupgrade", &specnode.Transport{Type: "httpupgrade", Path: "/up"}},
		}
		for _, sh := range shapes {
			t.Run(sh.name, func(t *testing.T) {
				node := vmessSpecNode("g7-vmess-"+sh.name, dead, vmessUUID, "aes-128-gcm", func(n *specnode.Node) {
					n.Transport = sh.tr
				})
				assertPinnedTwice(t, "transport "+sh.name, node, "transport "+sh.name+" is out of scope")
			})
		}
	})

	t.Run("fp-out-of-scope-pinned", func(t *testing.T) {
		// Dead port + reason assertion (no VMess TLS server needed for routing decision; recorded in run doc).
		node := vmessSpecNode("g7-vmess-fp", dead, vmessUUID, "aes-128-gcm", func(n *specnode.Node) {
			n.Security = &specnode.Security{Type: "tls", ServerName: "localhost", AllowInsecure: true, Fingerprint: "chrome"}
		})
		assertPinnedTwice(t, "fp", node, "uTLS fingerprint (fp) is out of scope")
	})

	t.Run("wrong-uuid-pin-still-fails", func(t *testing.T) {
		serverAddr := startVMessServerB(t)
		logs := &g7Logs{}
		comp := g7Comp(probe, logs)
		node := vmessSpecNode("g7-vmess-wrong", serverAddr, vmessWrongUUID, "aes-128-gcm", nil)

		res, err := comp.TestHandshakeNode(context.Background(), node)
		if err != nil {
			t.Fatalf("first probe Go error: %v", err)
		}
		if res.OK {
			t.Fatal("self-developed probe accepted a wrong UUID")
		}
		joined := logs.joined()
		if !strings.Contains(joined, "backend=selfdev") || !strings.Contains(joined, "pinned to sing-box") {
			t.Fatalf("first attempt not recorded as selfdev failure + pin:\n%s", joined)
		}
		t.Logf("G7 VMess wrong-UUID first: ok=%v err=%v\n%s", res.OK, res.Error, joined)

		logs.reset()
		res, err = comp.TestHandshakeNode(context.Background(), node)
		if err != nil {
			// Measured sing-box behaviour: if it surfaces a Go error instead of a failed
			// result, record it - but backend/log assertions below still must hold if logs exist.
			// Treat a Go error as probe failure for this leg only if routing was sing-box.
			joined2 := logs.joined()
			if !strings.Contains(joined2, "backend=sing-box") {
				t.Fatalf("second probe Go error %v and routing not sing-box:\n%s", err, joined2)
			}
			t.Logf("G7 VMess wrong-UUID pinned: sing-box probe surfaced Go error %v (measured) | %s", err, joined2)
			if strings.Contains(joined2, "backend=selfdev") {
				t.Fatalf("pinned node went back to selfdev:\n%s", joined2)
			}
			if !strings.Contains(joined2, "node pinned after selfdev failure") {
				t.Fatalf("pinned routing record missing reason:\n%s", joined2)
			}
			return
		}
		if res.OK {
			t.Fatal("pinned node reported success on sing-box with same wrong UUID")
		}
		joined = logs.joined()
		if strings.Contains(joined, "backend=selfdev") {
			t.Fatalf("pinned node went back to selfdev:\n%s", joined)
		}
		if !strings.Contains(joined, "backend=sing-box") || !strings.Contains(joined, "node pinned after selfdev failure") {
			t.Fatalf("pinned routing record missing backend or reason:\n%s", joined)
		}
		t.Logf("G7 VMess wrong-UUID pinned: probe still failed (err=%v) | %s", res.Error, joined)
	})
}
