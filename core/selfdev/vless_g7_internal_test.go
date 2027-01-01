package selfdev

// VLESS G7 internal-error leg (docs/自研协议路线-04-vless.md
// section 4.6 gate G7, discipline in section 3.3): an internal
// error in the self-developed path fails the whole operation
// and is reported as-is - the composite never secretly swaps
// to sing-box to hide a defect. This leg lives in the package
// itself because the Start fault seam is unexported; the
// routing/pinning legs are in diffrig/vless_g7_test.go.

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

func g7VLESSNode() *specnode.Node {
	return &specnode.Node{
		SchemaVersion: "1.0",
		ID:            "00000000-0000-4000-8000-000000000703",
		Name:          "g7-vless-internal",
		Protocol:      "vless",
		Server:        "127.0.0.1",
		Port:          10086,
		UDP:           true,
		Source:        specnode.SourceRef{Kind: "manual", Ref: "g7", Authorization: "user-provided"},
		VLESS:         &specnode.CredVLESS{UUID: "40732040-0000-4000-8000-000000000001"},
	}
}

func TestVLESSG7InternalErrorNoBackendSwap(t *testing.T) {
	var logs []string
	logf := func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) }

	t.Run("start-kindinternal", func(t *testing.T) {
		logs = nil
		sb := singbox.New(singbox.Options{})
		a := New(sb, Options{Policy: PolicyAuto, Logf: logf})
		a.planeStartFault = errors.New("injected plane defect (VLESS G7 drill)")

		err := a.StartNode(context.Background(), g7VLESSNode(), kernel.PlatformOptions{Mode: kernel.ModeManual})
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
			t.Fatalf("composite status = %s lastError=%v, want failed/internal", st.State, st.LastError)
		}
		if addr := a.MixedAddr(); addr != "" {
			t.Fatalf("MixedAddr = %q after failed start, want empty", addr)
		}
		t.Logf("G7 VLESS internal Start: err=%v status=%s logs=%q", err, st.State, joined)
	})

	t.Run("handshake-kindinternal-not-pinned", func(t *testing.T) {
		logs = nil
		sb := singbox.New(singbox.Options{})
		a := New(sb, Options{Policy: PolicyAuto, Logf: logf, ProbeURL: "://not-a-url"})
		node := g7VLESSNode()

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
			t.Fatalf("node routes to %s after internal error, want selfdev", b)
		}
		t.Logf("G7 VLESS internal handshake: err=%v logs=%q", err, joined)
	})
}
