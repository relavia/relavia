//go:build with_quic && with_utls && with_wireguard

package diffrig

// Trojan G7 fallback drill (docs/自研协议路线-02-trojan.md
// section 4.6, gate G7, and the section 3.3 discipline it
// drills): under the auto policy, item by item -
//
//  1. transport out-of-scope nodes are fixed to sing-box;
//  2. fp (uTLS fingerprint) out-of-scope nodes are fixed to
//     sing-box;
//  3. a wrong-password handshake failure pins the node: the
//     next decision point routes to sing-box and the probe
//     still fails - fallback changes the executing backend,
//     not the wrong password, so the drill asserts backend
//     and log correctness and never writes a pin as
//     "connection restored after fallback";
//  4. internal-error injection fails the whole start without
//     secretly swapping backends - that leg needs an
//     unexported fault seam and lives in the selfdev package
//     itself (core/selfdev/g7_internal_test.go).
//
// The Shadowsocks drill (TestRigFallbackDrill) does not count
// for any of this: Trojan has its own eligibility shapes, its
// own pin trigger (the identity-checked handshake of spec
// section 3.2) and its own fallback-site trap.
//
// Item 3 is drilled against both reference servers WITHOUT a
// fallback site, which is the shape where "still fails after
// the pin" is a true statement about both backends. The
// fallback-site shape is drilled separately and honestly: the
// self-developed probe fails (identity check), the node is
// pinned, the next probe runs on sing-box - and sing-box's
// probe reports success, because it has no identity check.
// That is the control-group defect already recorded at G4
// (spec section 4.6), not a G7 pass for that shape and not a
// reason to teach the self-developed engine the same false
// positive. The run record states both halves.

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"openproxy/core/selfdev"
	"openproxy/core/singbox"
	"openproxy/core/specnode"
)

// g7Logs collects composite routing records thread-safely.
type g7Logs struct {
	mu    sync.Mutex
	lines []string
}

func (g *g7Logs) logf(format string, args ...any) {
	g.mu.Lock()
	g.lines = append(g.lines, fmt.Sprintf(format, args...))
	g.mu.Unlock()
}

func (g *g7Logs) joined() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return strings.Join(g.lines, "\n")
}

func (g *g7Logs) reset() {
	g.mu.Lock()
	g.lines = nil
	g.mu.Unlock()
}

func g7Comp(probe string, logs *g7Logs) *selfdev.Adapter {
	// Short internal probe bound: grpc/http transports to a
	// dead server hang the sing-box probe until the bound
	// expires (the defect this drill caught was that expiry
	// surfacing as a Go context error instead of a failed
	// result), and the drill should not pay 20s per shape.
	sb := singbox.New(singbox.Options{ProbeURL: probe, ProbeTimeout: 5 * time.Second})
	return selfdev.New(sb, selfdev.Options{Policy: selfdev.PolicyAuto, ProbeURL: probe, Logf: logs.logf})
}

func TestTrojanRigFallbackDrillG7(t *testing.T) {
	certs := makeRigCerts(t)
	probe := startMarkerProbe(t)

	t.Run("transport-out-of-scope-pinned", func(t *testing.T) {
		// Routing is decided before any network activity
		// (spec section 3.3 decision point), so the drill
		// points every transport shape at a dead port: the
		// sing-box probe then fails fast, and what is being
		// asserted is the backend and the recorded reason,
		// twice per shape (fixed to sing-box is not a
		// one-shot reroute). Interop of these transports is
		// sing-box's own business, not this gate's.
		dead := fmt.Sprintf("127.0.0.1:%d", freePort(t))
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
				logs := &g7Logs{}
				comp := g7Comp(probe, logs)
				node := trojanSpecNode("g7-"+sh.name, dead, trojanTestPassword, func(n *specnode.Node) {
					n.Transport = sh.tr
				})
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
						t.Fatalf("attempt %d: %s node touched the self-developed backend:\n%s", attempt, sh.name, joined)
					}
					if !strings.Contains(joined, "backend=sing-box") ||
						!strings.Contains(joined, "transport "+sh.name+" is out of scope") {
						t.Fatalf("attempt %d: routing record missing backend or reason:\n%s", attempt, joined)
					}
					t.Logf("G7 transport %s attempt %d: %s", sh.name, attempt, joined)
				}
			})
		}
	})

	t.Run("fp-out-of-scope-pinned", func(t *testing.T) {
		// Against a real server A: the fp node must run on
		// sing-box (which has the uTLS stack) and the probe
		// result is whatever that backend honestly gets -
		// asserted here are backend and reason, and that the
		// self-developed engine never sees the node.
		serverAddr := startTrojanGo(t, trojanGoOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost"})
		logs := &g7Logs{}
		comp := g7Comp(probe, logs)
		node := trojanSpecNode("g7-fp", serverAddr, trojanTestPassword, func(n *specnode.Node) {
			n.Security.Fingerprint = "chrome"
		})
		for attempt := 1; attempt <= 2; attempt++ {
			logs.reset()
			res, err := comp.TestHandshakeNode(context.Background(), node)
			if err != nil {
				t.Fatalf("attempt %d: Go error %v", attempt, err)
			}
			joined := logs.joined()
			if strings.Contains(joined, "backend=selfdev") {
				t.Fatalf("attempt %d: fp node touched the self-developed backend:\n%s", attempt, joined)
			}
			if !strings.Contains(joined, "backend=sing-box") ||
				!strings.Contains(joined, "uTLS fingerprint (fp) is out of scope") {
				t.Fatalf("attempt %d: routing record missing backend or reason:\n%s", attempt, joined)
			}
			t.Logf("G7 fp attempt %d: sing-box probe ok=%v err=%v | %s", attempt, res.OK, res.Error, joined)
		}
	})

	t.Run("wrong-password-pin-still-fails", func(t *testing.T) {
		for _, srv := range []struct {
			name  string
			start func(t *testing.T) string
		}{
			{"trojan-go", func(t *testing.T) string {
				return startTrojanGo(t, trojanGoOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost"})
			}},
			{"singbox-inbound", func(t *testing.T) string {
				return startSingboxTrojanServer(t, trojanBoxOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost"})
			}},
		} {
			t.Run(srv.name, func(t *testing.T) {
				serverAddr := srv.start(t)
				logs := &g7Logs{}
				comp := g7Comp(probe, logs)
				node := trojanSpecNode("g7-wrong", serverAddr, "wrong-password", nil)

				res, err := comp.TestHandshakeNode(context.Background(), node)
				if err != nil {
					t.Fatalf("first probe Go error: %v", err)
				}
				if res.OK {
					t.Fatal("self-developed probe accepted a wrong password")
				}
				joined := logs.joined()
				if !strings.Contains(joined, "backend=selfdev") || !strings.Contains(joined, "pinned to sing-box") {
					t.Fatalf("first attempt not recorded as selfdev failure + pin:\n%s", joined)
				}
				t.Logf("G7 wrong-password/%s first:\n%s", srv.name, joined)

				logs.reset()
				res, err = comp.TestHandshakeNode(context.Background(), node)
				if err != nil {
					t.Fatalf("second probe Go error: %v", err)
				}
				if res.OK {
					t.Fatal("pinned node reported success on sing-box with the same wrong password - fallback must not restore a wrong-password connection")
				}
				joined = logs.joined()
				if strings.Contains(joined, "backend=selfdev") {
					t.Fatalf("pinned node went back to the self-developed backend:\n%s", joined)
				}
				if !strings.Contains(joined, "backend=sing-box") ||
					!strings.Contains(joined, "node pinned after selfdev failure") {
					t.Fatalf("pinned routing record missing backend or reason:\n%s", joined)
				}
				t.Logf("G7 wrong-password/%s pinned: probe still failed (err=%v) | %s", srv.name, res.Error, joined)
			})
		}
	})

	t.Run("wrong-password-with-fallback-site-control-defect", func(t *testing.T) {
		// Same drill, fallback site present. Backend and log
		// discipline must hold identically; the sing-box
		// probe result is the G4-recorded control defect
		// (no identity check, the fallback page counts as
		// success). Asserted as measured so a future control
		// fix turns this test red and forces the record to be
		// rewritten, instead of the defect silently changing
		// shape.
		fbAddr := strings.TrimPrefix(startFallbackSite(t), "http://")
		serverAddr := startSingboxTrojanServer(t, trojanBoxOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost", fallback: fbAddr})
		logs := &g7Logs{}
		comp := g7Comp(probe, logs)
		node := trojanSpecNode("g7-wrong-fb", serverAddr, "wrong-password", nil)

		res, err := comp.TestHandshakeNode(context.Background(), node)
		if err != nil {
			t.Fatalf("first probe Go error: %v", err)
		}
		if res.OK {
			t.Fatal("self-developed probe accepted a wrong password against a fallback server (identity check failed)")
		}
		if joined := logs.joined(); !strings.Contains(joined, "backend=selfdev") || !strings.Contains(joined, "pinned to sing-box") {
			t.Fatalf("first attempt not recorded as selfdev failure + pin:\n%s", joined)
		}
		logs.reset()
		res, err = comp.TestHandshakeNode(context.Background(), node)
		if err != nil {
			t.Fatalf("second probe Go error: %v", err)
		}
		joined := logs.joined()
		if strings.Contains(joined, "backend=selfdev") ||
			!strings.Contains(joined, "backend=sing-box") ||
			!strings.Contains(joined, "node pinned after selfdev failure") {
			t.Fatalf("pinned routing record wrong:\n%s", joined)
		}
		if !res.OK {
			t.Fatalf("sing-box probe failed against a fallback server - the G4 control defect (false positive) has changed shape; rewrite the G4/G7 records before adjusting this test")
		}
		t.Logf("G7 wrong-password+fallback: backend/log correct, sing-box probe ok=true is the recorded G4 control defect, NOT a restored connection | %s", joined)
	})
}
