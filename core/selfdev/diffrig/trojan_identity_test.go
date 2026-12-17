//go:build with_quic && with_utls && with_wireguard

package diffrig

// Option A live coverage (user ruling 2026-12-17): the identity
// check in our own sing-box probe layer, shape by shape. Every
// shape reaches the probe through the same mixed inbound, and
// each live shape below proves both halves: a marker probe
// succeeds, and an ordinary web page as the probe target fails
// via the identity check specifically (for transports, a wrong
// password may simply be dropped by the server instead of
// fallen back, so the ordinary-page probe is what isolates the
// identity check itself). Certificate pinning has no live leg:
// the pin field's exact semantics are still unmeasured (spec
// section 6 item 9), and inventing a pin would test a guess;
// the code path is the same single probe, recorded as such in
// the delivery report.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"openproxy/core/singbox"
	"openproxy/core/specnode"
)

func identityProbe(t *testing.T, node *specnode.Node, probeURL string) (ok bool, errText string) {
	t.Helper()
	sb := singbox.New(singbox.Options{ProbeURL: probeURL, ProbeTimeout: 10 * time.Second})
	res, err := sb.TestHandshakeNode(context.Background(), node)
	if err != nil {
		t.Fatalf("probe Go error: %v", err)
	}
	if res.Error != nil {
		errText = res.Error.Error()
	}
	return res.OK, errText
}

func TestTrojanRigProbeIdentityShapes(t *testing.T) {
	certs := makeRigCerts(t)
	marker := startMarkerProbe(t)
	ordinary := startFallbackSite(t)

	check := func(t *testing.T, node *specnode.Node) {
		t.Helper()
		if ok, e := identityProbe(t, node, marker); !ok {
			t.Fatalf("marker probe failed: %s", e)
		}
		ok, e := identityProbe(t, node, ordinary)
		if ok {
			t.Fatal("ordinary web page probe reported success - identity check missing for this shape")
		}
		if !strings.Contains(e, "identity check") {
			t.Fatalf("ordinary probe failed but not via the identity check: %s", e)
		}
	}

	t.Run("raw-and-custom-probe-url", func(t *testing.T) {
		addr := startSingboxTrojanServer(t, trojanBoxOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost"})
		node := trojanSpecNode("id-raw", addr, trojanTestPassword, nil)
		check(t, node)
		// Custom ProbeURL answering 204-empty is accepted, same
		// predicate as the default endpoint.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(srv.Close)
		if ok, e := identityProbe(t, node, srv.URL); !ok {
			t.Fatalf("custom 204-empty probe failed: %s", e)
		}
	})

	t.Run("fp-wrong-password-fallback", func(t *testing.T) {
		fbAddr := strings.TrimPrefix(ordinary, "http://")
		addr := startTrojanGo(t, trojanGoOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost", remoteAddr: fbAddr})
		good := trojanSpecNode("id-fp", addr, trojanTestPassword, func(n *specnode.Node) { n.Security.Fingerprint = "chrome" })
		if ok, e := identityProbe(t, good, marker); !ok {
			t.Fatalf("fp marker probe failed: %s", e)
		}
		bad := trojanSpecNode("id-fp-bad", addr, "wrong-password", func(n *specnode.Node) { n.Security.Fingerprint = "chrome" })
		ok, e := identityProbe(t, bad, marker)
		if ok {
			t.Fatal("fp wrong password against a fallback server reported success")
		}
		if !strings.Contains(e, "identity check") {
			t.Fatalf("fp fallback failed but not via the identity check: %s", e)
		}
	})

	shapes := []struct {
		name   string
		server map[string]any
		tr     *specnode.Transport
	}{
		{"ws", map[string]any{"type": "ws", "path": "/ws"}, &specnode.Transport{Type: "ws", Path: "/ws"}},
		{"grpc", map[string]any{"type": "grpc", "service_name": "gun"}, &specnode.Transport{Type: "grpc", ServiceName: "gun"}},
		{"http", map[string]any{"type": "http", "path": "/"}, &specnode.Transport{Type: "http", Path: "/"}},
		{"httpupgrade", map[string]any{"type": "httpupgrade", "path": "/up"}, &specnode.Transport{Type: "httpupgrade", Path: "/up"}},
	}
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			addr := startSingboxTrojanServer(t, trojanBoxOpts{password: trojanTestPassword, certPath: certs.certPath, keyPath: certs.keyPath, sni: "localhost", transport: sh.server})
			node := trojanSpecNode("id-"+sh.name, addr, trojanTestPassword, func(n *specnode.Node) { n.Transport = sh.tr })
			check(t, node)
		})
	}
}
