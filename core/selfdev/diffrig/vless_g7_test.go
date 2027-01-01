//go:build with_quic && with_utls && with_wireguard

package diffrig

// VLESS G7 fallback drill (docs/自研协议路线-04-vless.md
// section 4.6 gate G7, discipline in section 3.3): under the
// auto policy, item by item -
//
//  1. flow out-of-scope nodes (both values x tls/reality
//     security) are fixed to sing-box, with the flow reason
//     recorded (flow is checked before security in the
//     eligibility decision, so a flow+reality node pins for
//     its FLOW, not for reality - the two reasons are kept
//     separate, per spec section 2.3);
//  2. security=reality (flow empty) is fixed to sing-box with
//     the reality reason;
//  3. ws/grpc/http/httpupgrade transports are fixed to
//     sing-box;
//  4. fp (uTLS fingerprint, security=tls) is fixed to sing-box
//     with the fp reason - a different reason from reality's;
//  5. a wrong-UUID handshake failure pins the node: the next
//     decision point routes to sing-box and the probe still
//     fails - drilled against server B (no fallbacks) and
//     against server A with a fallbacks site (the section
//     3.2/4.4 false-positive veto shape);
//  6. encryption non-none is NOT a fallback item: both
//     backends refuse it (KindUnsupported), asserted
//     separately below;
//  7. internal-error injection fails the whole operation
//     without secretly swapping backends - that leg needs an
//     unexported fault seam and lives in the selfdev package
//     itself (core/selfdev/vless_g7_internal_test.go).
//
// Routing assertions are strict (backend + exact reason
// substring, never selfdev). The probe OUTCOME is asserted as
// "never success": in the recorded run every pinned shape
// surfaced as a failed result; should a shape instead surface
// as a Go error from the sing-box probe (a control-group
// surface behaviour, cf. S0 items 5/7), that is recorded as
// measured, not papered over, and never counted as a pass.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"openproxy/core/kernel"
	"openproxy/core/selfdev"
	"openproxy/core/selfdev/vless"
	"openproxy/core/singbox"
	"openproxy/core/specnode"
)

// vlessG7RealityPubKey is a TEST-ONLY syntactically valid
// X25519-shaped public key (32 zero bytes, base64url) for
// reality nodes in this drill. It belongs to no real node.
const vlessG7RealityPubKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func vlessKindChain(err error) []kernel.Kind {
	var out []kernel.Kind
	for err != nil {
		var ke *kernel.Error
		if errors.As(err, &ke) {
			// errors.As finds the outermost *kernel.Error;
			// walk the unwrap chain manually for the rest.
			out = append(out, ke.Kind)
			err = ke.Err
			continue
		}
		break
	}
	return out
}

func TestVLESSRigFallbackDrillG7(t *testing.T) {
	probe := startMarkerProbe(t)
	dead := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	// assertPinnedTwice: two decision points, both fixed to
	// sing-box with the exact reason, never selfdev, never a
	// successful probe.
	assertPinnedTwice := func(t *testing.T, name string, node *specnode.Node, reason string) {
		t.Helper()
		logs := &g7Logs{}
		comp := g7Comp(probe, logs)
		for attempt := 1; attempt <= 2; attempt++ {
			logs.reset()
			res, err := comp.TestHandshakeNode(context.Background(), node)
			if err != nil {
				if res != nil && res.OK {
					t.Fatalf("attempt %d: Go error %v but result OK", attempt, err)
				}
				joined := logs.joined()
				if strings.Contains(joined, "backend=selfdev") {
					t.Fatalf("attempt %d: %s node touched selfdev:\n%s", attempt, name, joined)
				}
				if !strings.Contains(joined, "backend=sing-box") || !strings.Contains(joined, reason) {
					t.Fatalf("attempt %d: routing record missing backend or reason %q:\n%s", attempt, reason, joined)
				}
				t.Logf("G7 VLESS %s attempt %d: probe surfaced Go error (control-group surface, measured): %v | %s", name, attempt, err, joined)
				continue
			}
			if res.OK {
				t.Fatalf("attempt %d: dead/refused server probe reported success", attempt)
			}
			joined := logs.joined()
			if strings.Contains(joined, "backend=selfdev") {
				t.Fatalf("attempt %d: %s node touched selfdev:\n%s", attempt, name, joined)
			}
			if !strings.Contains(joined, "backend=sing-box") || !strings.Contains(joined, reason) {
				t.Fatalf("attempt %d: routing record missing backend or reason %q:\n%s", attempt, reason, joined)
			}
			t.Logf("G7 VLESS %s attempt %d: %s", name, attempt, joined)
		}
	}

	t.Run("flow-out-of-scope-pinned", func(t *testing.T) {
		flows := []string{"xtls-rprx-vision", "xtls-rprx-vision-udp443"}
		secs := []struct {
			name string
			sec  *specnode.Security
		}{
			{"tls", &specnode.Security{Type: "tls", ServerName: "localhost", AllowInsecure: true}},
			{"reality", &specnode.Security{Type: "reality", ServerName: "www.example.com", PublicKey: vlessG7RealityPubKey}},
		}
		for _, flow := range flows {
			for _, sc := range secs {
				flow, sc := flow, sc
				t.Run(flow+"/"+sc.name, func(t *testing.T) {
					node := vlessSpecNode("g7-vless-flow", dead, vlessUUID, func(n *specnode.Node) {
						n.VLESS.Flow = flow
						n.Security = sc.sec
					})
					assertPinnedTwice(t, "flow "+flow+"+"+sc.name, node,
						"flow is out of scope for the self-developed engine: "+flow)
				})
			}
		}
	})

	t.Run("reality-out-of-scope-pinned", func(t *testing.T) {
		node := vlessSpecNode("g7-vless-reality", dead, vlessUUID, func(n *specnode.Node) {
			n.Security = &specnode.Security{Type: "reality", ServerName: "www.example.com", PublicKey: vlessG7RealityPubKey}
		})
		assertPinnedTwice(t, "reality", node, "security type reality is out of scope")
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
			sh := sh
			t.Run(sh.name, func(t *testing.T) {
				node := vlessSpecNode("g7-vless-"+sh.name, dead, vlessUUID, func(n *specnode.Node) {
					n.Transport = sh.tr
				})
				assertPinnedTwice(t, "transport "+sh.name, node, "transport "+sh.name+" is out of scope")
			})
		}
	})

	t.Run("fp-out-of-scope-pinned", func(t *testing.T) {
		// fp under security=tls: the fp reason, kept separate
		// from the reality reason (spec section 2.3).
		node := vlessSpecNode("g7-vless-fp", dead, vlessUUID, func(n *specnode.Node) {
			n.Security = &specnode.Security{Type: "tls", ServerName: "localhost", AllowInsecure: true, Fingerprint: "chrome"}
		})
		assertPinnedTwice(t, "fp", node, "uTLS fingerprint (fp) is out of scope")
	})

	// Wrong-UUID drill body, shared by the two server forms.
	assertWrongUUID := func(t *testing.T, serverAddr string) {
		t.Helper()
		logs := &g7Logs{}
		comp := g7Comp(probe, logs)
		node := vlessSpecNode("g7-vless-wrong", serverAddr, vlessWrongUUID, nil)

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
		t.Logf("G7 VLESS wrong-UUID first: ok=%v err=%v\n%s", res.OK, res.Error, joined)

		logs.reset()
		res, err = comp.TestHandshakeNode(context.Background(), node)
		if err != nil {
			joined2 := logs.joined()
			if !strings.Contains(joined2, "backend=sing-box") {
				t.Fatalf("second probe Go error %v and routing not sing-box:\n%s", err, joined2)
			}
			if strings.Contains(joined2, "backend=selfdev") {
				t.Fatalf("pinned node went back to selfdev:\n%s", joined2)
			}
			if !strings.Contains(joined2, "node pinned after selfdev failure") {
				t.Fatalf("pinned routing record missing reason:\n%s", joined2)
			}
			t.Logf("G7 VLESS wrong-UUID pinned: sing-box probe surfaced Go error %v (measured) | %s", err, joined2)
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
		t.Logf("G7 VLESS wrong-UUID pinned: probe still failed (err=%v) | %s", res.Error, joined)
	}

	t.Run("wrong-uuid-pin-still-fails-no-fallbacks", func(t *testing.T) {
		assertWrongUUID(t, startVLESSServerB(t, "127.0.0.1"))
	})

	t.Run("wrong-uuid-pin-still-fails-with-fallbacks", func(t *testing.T) {
		// Server A (Xray) with fallbacks to an ordinary site:
		// the veto shape. Requires the xray binary; when it
		// is absent this subtest skips loudly (findXray) and
		// the leg runs in CI.
		fbSite := startFallbackSite(t)
		_, fbPort := hostPort(strings.TrimPrefix(fbSite, "http://"))
		assertWrongUUID(t, startXrayVLESSFallbacks(t, fbPort))
	})

	t.Run("encryption-bilateral-refusal-not-fallback", func(t *testing.T) {
		// Single, separate assertion (spec sections 1.3/4.6):
		// encryption non-none is refused by BOTH backends,
		// never a fallback item and never silently run as
		// none.
		for _, enc := range []string{"mlkem768x25519plus.native", "auto-unknown-string"} {
			// Self-developed engine, direct: KindUnsupported.
			if _, err := vless.NewClient(vless.Config{UUID: vlessUUID, Encryption: enc}); err == nil {
				t.Fatalf("encryption %q: self-developed engine accepted it", enc)
			} else if kernel.KindOf(err) != kernel.KindUnsupported {
				t.Fatalf("encryption %q: engine error kind = %s, want unsupported (%v)", enc, kernel.KindOf(err), err)
			}
			// Composite under the selfdev gear: KindUnsupported
			// as a Go error (an error, not a reroute).
			node := vlessSpecNode("g7-vless-enc", dead, vlessUUID, func(n *specnode.Node) {
				n.VLESS.Encryption = enc
			})
			sb := singbox.New(singbox.Options{ProbeURL: probe})
			compSelf := selfdev.New(sb, selfdev.Options{Policy: selfdev.PolicySelfdev, ProbeURL: probe})
			res, err := compSelf.TestHandshakeNode(context.Background(), node)
			if err == nil {
				t.Fatalf("encryption %q: selfdev gear returned a result (ok=%v), want KindUnsupported error", enc, res != nil && res.OK)
			}
			if kernel.KindOf(err) != kernel.KindUnsupported {
				t.Fatalf("encryption %q: selfdev gear kind = %s, want unsupported (%v)", enc, kernel.KindOf(err), err)
			}
			t.Logf("G7 VLESS encryption %q selfdev refusal: %v", enc, err)
		}

		// Control side under auto: the node routes to sing-box
		// with the bilateral-refusal reason recorded, and the
		// sing-box probe refuses it too - it never runs as
		// none and never succeeds. Its compile-layer refusal
		// is KindUnsupported; the TestHandshake surface wraps
		// compile errors as KindInternal (S0 item 7, a known
		// control-side surface inconsistency) - both facts
		// are asserted/recorded as measured.
		enc := "mlkem768x25519plus.native"
		node := vlessSpecNode("g7-vless-enc-auto", dead, vlessUUID, func(n *specnode.Node) {
			n.VLESS.Encryption = enc
		})
		logs := &g7Logs{}
		comp := g7Comp(probe, logs)
		res, err := comp.TestHandshakeNode(context.Background(), node)
		joined := logs.joined()
		if strings.Contains(joined, "backend=selfdev") {
			t.Fatalf("encryption node touched selfdev under auto:\n%s", joined)
		}
		if !strings.Contains(joined, "backend=sing-box") ||
			!strings.Contains(joined, "vless encryption is not supported by either backend") {
			t.Fatalf("encryption routing record missing backend or bilateral reason:\n%s", joined)
		}
		if err == nil {
			if res != nil && res.OK {
				t.Fatal("encryption node reported success on sing-box - bilateral refusal broken")
			}
			t.Logf("G7 VLESS encryption auto: sing-box probe failed as a result (err=%v) | %s", res.Error, joined)
			return
		}
		chain := vlessKindChain(err)
		t.Logf("G7 VLESS encryption auto: sing-box surface kind chain=%v err=%v | %s", chain, err, joined)
		foundUnsupported := false
		for _, k := range chain {
			if k == kernel.KindUnsupported {
				foundUnsupported = true
			}
		}
		if !foundUnsupported {
			t.Fatalf("encryption auto: error chain %v carries no KindUnsupported refusal: %v", chain, err)
		}
	})
}
