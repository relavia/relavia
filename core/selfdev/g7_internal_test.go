package selfdev

// Trojan G7 internal-error leg (docs/自研协议路线-02-trojan.md
// section 4.6 gate G7, discipline in section 3.3): an internal
// error in the self-developed path fails the whole operation
// and is reported as-is - the composite never secretly swaps
// to sing-box to hide a defect. This leg lives in the package
// itself because the Start fault seam is unexported; the
// routing/pinning legs are in diffrig/trojan_g7_test.go.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"openproxy/core/kernel"
	"openproxy/core/singbox"
	"openproxy/core/specnode"
)

func g7TrojanNode() *specnode.Node {
	return &specnode.Node{
		SchemaVersion: "1.0",
		ID:            "00000000-0000-4000-8000-000000000701",
		Name:          "g7-internal",
		Protocol:      "trojan",
		Server:        "127.0.0.1",
		Port:          443,
		Security:      &specnode.Security{Type: "tls", ServerName: "localhost", AllowInsecure: true},
		Source:        specnode.SourceRef{Kind: "manual", Ref: "g7", Authorization: "user-provided"},
		Trojan:        &specnode.CredTrojan{Password: "g7-test-only"},
	}
}

func TestTrojanG7InternalErrorNoBackendSwap(t *testing.T) {
	var logs []string
	logf := func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }

	t.Run("start-kindinternal", func(t *testing.T) {
		logs = nil
		sb := singbox.New(singbox.Options{})
		a := New(sb, Options{Policy: PolicyAuto, Logf: logf})
		a.planeStartFault = errors.New("injected plane defect (G7 drill)")

		err := a.StartNode(context.Background(), g7TrojanNode(), kernel.PlatformOptions{Mode: kernel.ModeManual})
		if err == nil {
			t.Fatal("injected internal error did not fail the start")
		}
		if kernel.KindOf(err) != kernel.KindInternal {
			t.Fatalf("start error kind = %s, want internal (%v)", kernel.KindOf(err), err)
		}
		joined := strings.Join(logs, "\n")
		if strings.Contains(joined, "backend=sing-box") {
			t.Fatalf("internal error secretly swapped to sing-box:\n%s", joined)
		}
		if st := sb.Status().State; st == kernel.StateRunning || st == kernel.StateStarting {
			t.Fatalf("sing-box backend is %s after a failed self-developed start", st)
		}
		st := a.Status()
		if st.State != kernel.StateFailed || st.LastError == nil || st.LastError.Kind != kernel.KindInternal {
			t.Fatalf("composite status = %s lastError=%v, want failed/internal reported as-is", st.State, st.LastError)
		}
		if addr := a.MixedAddr(); addr != "" {
			t.Fatalf("MixedAddr = %q after failed start, want empty", addr)
		}
		t.Logf("G7 internal Start: err=%v status=%s logs=%q", err, st.State, joined)
	})

	t.Run("handshake-kindinternal-not-pinned", func(t *testing.T) {
		// A malformed probe URL is a real KindInternal on the
		// Trojan handshake path (no seam needed). It must
		// surface as the internal error itself: no sing-box
		// reroute, and no pin either - pinning is for a node
		// whose handshake failed, not for our own defect, or
		// the defect would hide behind the pin.
		logs = nil
		sb := singbox.New(singbox.Options{})
		a := New(sb, Options{Policy: PolicyAuto, Logf: logf, ProbeURL: "://not-a-url"})
		node := g7TrojanNode()

		res, err := a.TestHandshakeNode(context.Background(), node)
		if err == nil {
			t.Fatalf("malformed probe URL returned a result (ok=%v), want KindInternal", res.OK)
		}
		if kernel.KindOf(err) != kernel.KindInternal {
			t.Fatalf("handshake error kind = %s, want internal (%v)", kernel.KindOf(err), err)
		}
		joined := strings.Join(logs, "\n")
		if strings.Contains(joined, "backend=sing-box") || strings.Contains(joined, "pinned") {
			t.Fatalf("internal handshake error rerouted or pinned:\n%s", joined)
		}
		if a.pinned(node) {
			t.Fatal("node pinned by an internal error")
		}
		if b, _ := a.route(node); b != BackendSelfdev {
			t.Fatalf("node routes to %s after internal error, want selfdev (defect stays visible)", b)
		}
		t.Logf("G7 internal handshake: err=%v logs=%q", err, joined)
	})
}
