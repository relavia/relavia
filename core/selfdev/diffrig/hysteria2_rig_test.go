//go:build with_quic && with_utls && with_wireguard

package diffrig

// Differential rig for the self-developed Hysteria2 engine
// (spec 05 section 5; S0 report: docs/自研协议路线-05-quic
// 家族-S0核对报告.md). Server A is the official hysteria
// binary (app v2.14.2, located via RELAVIA_HYSTERIA - the
// same pin as the S0 bench), server B is a sing-box
// Hysteria2 inbound, and the control client is sing-box's own
// Hysteria2 outbound behind a mixed inbound.
//
// Every QUIC leg needs UDP loopback. Environments that block
// it (the local sandbox blocks all UDP) skip these tests
// loudly through the udpEchoServer probe; the legs then run
// in CI, where the S0 bench already proved UDP works. A skip
// here is an environment statement, never a pass.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"openproxy/core/selfdev/hysteria2"
	"openproxy/core/selfdev/shadowsocks"
)

const hy2RigAuth = "s1-hy2-rig-auth" // TEST-ONLY
const hy2RigObfs = "s1-hy2-rig-obfs" // TEST-ONLY

func hy2FreeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// requireHy2UDP gates every QUIC leg on a working plain-UDP
// loopback round trip (the diffrig probe).
func requireHy2UDP(t *testing.T) {
	t.Helper()
	if _, ok := udpEchoServer(t); !ok {
		t.Skip("diffrig: UDP loopback blocked in this environment - Hysteria2 QUIC legs run in CI")
	}
}

// startHy2ServerA starts the official hysteria binary with
// the given extra YAML sections appended ("" for none).
func startHy2ServerA(t *testing.T, certs *rigCerts, auth, extra string) string {
	t.Helper()
	bin := os.Getenv("RELAVIA_HYSTERIA")
	if bin == "" {
		bin, _ = exec.LookPath("hysteria")
	}
	if bin == "" {
		t.Skip("diffrig: hysteria (server A) not found via RELAVIA_HYSTERIA or PATH - server A legs skipped")
	}
	port := hy2FreeUDPPort(t)
	cfg := fmt.Sprintf(`listen: 127.0.0.1:%d
tls:
  cert: %s
  key: %s
auth:
  type: password
  password: %s
%s`, port, certs.certPath, certs.keyPath, auth, extra)
	confPath := filepath.Join(t.TempDir(), "hy2-server.yaml")
	if err := os.WriteFile(confPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "server", "-c", confPath)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("hysteria server output:\n%s", out.String())
		}
	})
	time.Sleep(400 * time.Millisecond)
	return fmt.Sprintf("127.0.0.1:%d", port)
}

// startHy2ServerB starts a sing-box Hysteria2 inbound.
func startHy2ServerB(t *testing.T, certs *rigCerts, certPath, auth string, obfs map[string]any) string {
	t.Helper()
	port := hy2FreeUDPPort(t)
	inbound := map[string]any{
		"type": "hysteria2", "tag": "hy2-in",
		"listen": "127.0.0.1", "listen_port": port,
		"users": []any{map[string]any{"password": auth}},
		"tls": map[string]any{
			"enabled":          true,
			"certificate_path": certPath,
			"key_path":         certs.keyPath,
		},
	}
	if obfs != nil {
		inbound["obfs"] = obfs
	}
	startBox(t, map[string]any{
		"log":       map[string]any{"level": "error"},
		"inbounds":  []any{inbound},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
	})
	return fmt.Sprintf("127.0.0.1:%d", port)
}

// startHy2Control starts the control client (sing-box
// Hysteria2 outbound behind a mixed inbound) and returns the
// mixed address.
func startHy2Control(t *testing.T, serverAddr, auth string, obfs map[string]any) string {
	t.Helper()
	host, portStr, err := net.SplitHostPort(serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portStr)
	mixedPort := freePort(t)
	outbound := map[string]any{
		"type": "hysteria2", "tag": "hy2-out",
		"server": host, "server_port": port, "password": auth,
		"tls": map[string]any{"enabled": true, "insecure": true},
	}
	if obfs != nil {
		outbound["obfs"] = obfs
	}
	startBox(t, map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{
			"type": "mixed", "tag": "mixed-in",
			"listen": "127.0.0.1", "listen_port": mixedPort,
		}},
		"outbounds": []any{outbound},
		"route":     map[string]any{"final": "hy2-out"},
	})
	return fmt.Sprintf("127.0.0.1:%d", mixedPort)
}

func hy2RigClient(t *testing.T, certs *rigCerts, mutate func(*hysteria2.Config)) *hysteria2.Client {
	t.Helper()
	cfg := hysteria2.Config{
		Auth: hy2RigAuth, UDPEnabled: true,
		ServerName: "localhost", RootCAs: certs.caPool,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	c, err := hysteria2.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func hy2ObfsMap() map[string]any {
	return map[string]any{"type": "salamander", "password": hy2RigObfs}
}

const hy2ObfsYAML = `obfs:
  type: salamander
  salamander:
    password: ` + hy2RigObfs + "\n"

// --- G1: interop matrix -------------------------------------------------

func TestHy2RigInteropTCP(t *testing.T) {
	requireHy2UDP(t)
	certs := makeRigCerts(t)
	echoAddr := startEchoTCP(t)
	echoTarget := parseAddr(t, echoAddr)
	domainTarget := shadowsocks.Addr{Host: "localhost", Port: echoTarget.Port}
	payloads := [][]byte{pattern(100, 0x21), pattern(64*1024, 0x37), pattern(1<<20, 0x49)}

	variants := []struct {
		name   string
		server func(t *testing.T) string
		mutate func(*hysteria2.Config)
		obfs   map[string]any
	}{
		{"A-plain", func(t *testing.T) string { return startHy2ServerA(t, certs, hy2RigAuth, "") }, nil, nil},
		{"A-obfs", func(t *testing.T) string { return startHy2ServerA(t, certs, hy2RigAuth, hy2ObfsYAML) },
			func(c *hysteria2.Config) { c.ObfsType, c.ObfsPassword = "salamander", hy2RigObfs }, hy2ObfsMap()},
		{"B-plain", func(t *testing.T) string { return startHy2ServerB(t, certs, certs.certPath, hy2RigAuth, nil) }, nil, nil},
		{"B-obfs", func(t *testing.T) string { return startHy2ServerB(t, certs, certs.certPath, hy2RigAuth, hy2ObfsMap()) },
			func(c *hysteria2.Config) { c.ObfsType, c.ObfsPassword = "salamander", hy2RigObfs }, hy2ObfsMap()},
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			serverAddr := v.server(t)
			ctx := context.Background()
			client := hy2RigClient(t, certs, v.mutate)
			for i, payload := range payloads {
				conn, err := client.DialTCP(ctx, serverAddr, echoTarget)
				if err != nil {
					t.Fatalf("selfdev dial payload %d: %v", i, err)
				}
				got := echoRoundTrip(t, conn, payload)
				_ = conn.Close()
				if !bytes.Equal(got, payload) {
					t.Fatalf("selfdev echo payload %d corrupted (%d of %d bytes)", i, len(got), len(payload))
				}
			}
			// Domain-form target.
			conn, err := client.DialTCP(ctx, serverAddr, domainTarget)
			if err != nil {
				t.Fatalf("selfdev dial domain target: %v", err)
			}
			got := echoRoundTrip(t, conn, payloads[0])
			_ = conn.Close()
			if !bytes.Equal(got, payloads[0]) {
				t.Fatal("selfdev echo via domain target corrupted")
			}
			// Control leg: identical payloads through
			// sing-box's own client must agree byte for byte.
			mixed := startHy2Control(t, serverAddr, hy2RigAuth, v.obfs)
			for i, payload := range payloads {
				sc := socks5Connect(t, mixed, echoTarget)
				got := echoRoundTrip(t, sc, payload)
				_ = sc.Close()
				if !bytes.Equal(got, payload) {
					t.Fatalf("control echo payload %d corrupted", i)
				}
			}
		})
	}
}

func TestHy2RigInteropUDP(t *testing.T) {
	requireHy2UDP(t)
	certs := makeRigCerts(t)
	echoAddrStr, ok := udpEchoServer(t)
	if !ok {
		t.Skip("UDP echo unavailable")
	}
	echoTarget := parseAddr(t, echoAddrStr)
	ctx := context.Background()

	run := func(t *testing.T, serverAddr string, client *hysteria2.Client, sizes []int) {
		pc, err := client.DialUDP(ctx, serverAddr)
		if err != nil {
			t.Fatalf("dial udp: %v", err)
		}
		defer pc.Close()
		_ = pc.SetDeadline(time.Now().Add(20 * time.Second))
		for _, size := range sizes {
			payload := pattern(size, byte(0x50+size%26))
			if _, err := pc.WriteTo(payload, echoTarget); err != nil {
				t.Fatalf("write %d: %v", size, err)
			}
			buf := make([]byte, 64*1024)
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				t.Fatalf("read %d: %v", size, err)
			}
			if from != echoTarget {
				t.Fatalf("size %d: reply from %v, want %v", size, from, echoTarget)
			}
			if !bytes.Equal(buf[:n], payload) {
				t.Fatalf("size %d: echo mismatch (%d bytes back)", size, n)
			}
		}
	}

	t.Run("A", func(t *testing.T) {
		serverAddr := startHy2ServerA(t, certs, hy2RigAuth, "")
		run(t, serverAddr, hy2RigClient(t, certs, nil), []int{100, 1000, 3000})
	})
	// Server A's measured single-packet ceiling is
	// (4064, 4072] with silent drop above it (S0 item 8,
	// re-measured by the CI round of run 53254832262 where
	// the original 20000-byte equality leg timed out on
	// read): a 20000-byte datagram via A is a
	// characterisation leg, not an equality leg - the
	// outcome must be one of the honest forms (full echo,
	// a truncated prefix, or loss), never corruption.
	t.Run("A-ceiling-characterisation", func(t *testing.T) {
		serverAddr := startHy2ServerA(t, certs, hy2RigAuth, "")
		client := hy2RigClient(t, certs, nil)
		pc, err := client.DialUDP(ctx, serverAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		_ = pc.SetDeadline(time.Now().Add(8 * time.Second))
		payload := pattern(20000, 0x5A)
		if _, err := pc.WriteTo(payload, echoTarget); err != nil {
			t.Fatalf("write: %v", err)
		}
		buf := make([]byte, 64*1024)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Logf("HY2-EVIDENCE: A 20000-byte datagram: lost (%v) - consistent with the S0 measured A ceiling (4064, 4072] silent drop", err)
			return
		}
		if !bytes.Equal(buf[:n], payload[:n]) {
			t.Fatalf("A 20000-byte datagram: corrupted bytes, not a clean prefix (n=%d)", n)
		}
		t.Logf("HY2-EVIDENCE: A 20000-byte datagram: %d bytes back (full=%v)", n, n == len(payload))
	})
	t.Run("A-obfs", func(t *testing.T) {
		serverAddr := startHy2ServerA(t, certs, hy2RigAuth, hy2ObfsYAML)
		run(t, serverAddr, hy2RigClient(t, certs, func(c *hysteria2.Config) {
			c.ObfsType, c.ObfsPassword = "salamander", hy2RigObfs
		}), []int{100, 3000})
	})
	t.Run("B", func(t *testing.T) {
		serverAddr := startHy2ServerB(t, certs, certs.certPath, hy2RigAuth, nil)
		run(t, serverAddr, hy2RigClient(t, certs, nil), []int{100, 1000, 3000})
	})
	// Server B's measured single-packet ceiling is exactly
	// 4096 with truncation (S0 item 8): a 5000-byte datagram
	// is a characterisation leg, not an equality leg - the
	// outcome must be one of the three honest forms (full
	// echo if the path reassembles above the ceiling, a
	// truncated prefix, or loss), never corruption.
	t.Run("B-ceiling-characterisation", func(t *testing.T) {
		serverAddr := startHy2ServerB(t, certs, certs.certPath, hy2RigAuth, nil)
		client := hy2RigClient(t, certs, nil)
		pc, err := client.DialUDP(ctx, serverAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		_ = pc.SetDeadline(time.Now().Add(8 * time.Second))
		payload := pattern(5000, 0x5A)
		if _, err := pc.WriteTo(payload, echoTarget); err != nil {
			t.Fatalf("write: %v", err)
		}
		buf := make([]byte, 64*1024)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Logf("HY2-EVIDENCE: B 5000-byte datagram: lost (%v) - consistent with the S0 truncation/drop family", err)
			return
		}
		if !bytes.Equal(buf[:n], payload[:n]) {
			t.Fatalf("B 5000-byte datagram: corrupted bytes, not a clean prefix (n=%d)", n)
		}
		t.Logf("HY2-EVIDENCE: B 5000-byte datagram: %d bytes back (full=%v)", n, n == len(payload))
	})
	// Control leg over the same servers (SOCKS UDP through
	// sing-box's own client).
	t.Run("control-A", func(t *testing.T) {
		serverAddr := startHy2ServerA(t, certs, hy2RigAuth, "")
		mixed := startHy2Control(t, serverAddr, hy2RigAuth, nil)
		uc := socksAssociate(t, mixed)
		for _, size := range []int{100, 1000, 3000} {
			payload := pattern(size, 0x61)
			_, got, err := uc.exchange(t, echoTarget, payload, 10*time.Second)
			if err != nil {
				t.Fatalf("control exchange %d: %v", size, err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("control echo %d mismatch", size)
			}
		}
	})
}

// --- G3: structural layer -------------------------------------------------

// TestHy2RigG3StructuralDegraded records the G3 degradation
// for this slice (spec section 5.3): neither server exposes
// a byte-counting termination instrument (no access log with
// byte counts on A, no counters on B's inbound), so the
// termination layer is covered at result level in G1/G4 and
// the structure layer by the frozen vector set - there is no
// server-side byte stream to compare against, and inventing
// one would be theatre. The skip is the record.
func TestHy2RigG3StructuralDegraded(t *testing.T) {
	t.Skip("diffrig: G3 termination/structural layer degraded for hysteria2 - neither server exposes byte counters; " +
		"structure-level evidence is the frozen vector set (engine TestVectors) and result-level equality is G1/G4. See the run record.")
}

// --- G4: negatives ---------------------------------------------------------

func TestHy2RigG4Negatives(t *testing.T) {
	requireHy2UDP(t)
	certs := makeRigCerts(t)
	ctx := context.Background()

	t.Run("wrong-auth-A-404-form", func(t *testing.T) {
		serverAddr := startHy2ServerA(t, certs, hy2RigAuth, "")
		client := hy2RigClient(t, certs, func(c *hysteria2.Config) { c.Auth = "wrong-auth" })
		if _, err := client.Authenticate(ctx, serverAddr); err == nil {
			t.Fatal("wrong auth authenticated against server A")
		} else if !strings.Contains(err.Error(), "404") {
			t.Fatalf("wrong-auth error = %v, want the measured 404 form (S0 item 7)", err)
		}
	})

	t.Run("masquerade-200-is-failure", func(t *testing.T) {
		site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ordinary web site"))
		}))
		defer site.Close()
		extra := fmt.Sprintf("masquerade:\n  type: proxy\n  proxy:\n    url: %s\n    rewriteHost: true\n", site.URL)
		serverAddr := startHy2ServerA(t, certs, hy2RigAuth, extra)
		client := hy2RigClient(t, certs, func(c *hysteria2.Config) { c.Auth = "wrong-auth" })
		// A wrong credential falls through to the masquerade
		// site, which answers 200: the control group judges
		// that a failure, and so must this engine (spec
		// section 5.4 veto sample).
		if _, err := client.Authenticate(ctx, serverAddr); err == nil {
			t.Fatal("masquerade 200 answer accepted as authentication")
		} else if !strings.Contains(err.Error(), "200") {
			t.Fatalf("masquerade error = %v, want the 200 form named", err)
		}
		// The right credential still authenticates.
		good := hy2RigClient(t, certs, nil)
		if _, err := good.Authenticate(ctx, serverAddr); err != nil {
			t.Fatalf("correct auth against masquerade server: %v", err)
		}
	})

	t.Run("wrong-auth-B", func(t *testing.T) {
		serverAddr := startHy2ServerB(t, certs, certs.certPath, hy2RigAuth, nil)
		client := hy2RigClient(t, certs, func(c *hysteria2.Config) { c.Auth = "wrong-auth" })
		if _, err := client.Authenticate(ctx, serverAddr); err == nil {
			t.Fatal("wrong auth authenticated against server B")
		}
	})

	t.Run("cert-forms", func(t *testing.T) {
		serverAddr := startHy2ServerB(t, certs, certs.certPath, hy2RigAuth, nil)
		// Verified chain, correct name: the ONLY certificate
		// form that passes without insecure (spec 5.4).
		good := hy2RigClient(t, certs, nil)
		if _, err := good.Authenticate(ctx, serverAddr); err != nil {
			t.Fatalf("CA-verified auth: %v", err)
		}
		// No root pool, not insecure: must fail.
		noRoots := hy2RigClient(t, certs, func(c *hysteria2.Config) { c.RootCAs = nil })
		if _, err := noRoots.Authenticate(ctx, serverAddr); err == nil {
			t.Fatal("self-signed-CA cert accepted without roots and without insecure")
		}
		// Wrong name: must fail.
		wrongName := hy2RigClient(t, certs, func(c *hysteria2.Config) { c.ServerName = "wrong.example" })
		if _, err := wrongName.Authenticate(ctx, serverAddr); err == nil {
			t.Fatal("wrong-host cert accepted")
		}
		// allowInsecure with no roots: passes (the single
		// documented relaxation).
		insecure := hy2RigClient(t, certs, func(c *hysteria2.Config) {
			c.RootCAs = nil
			c.AllowInsecure = true
		})
		if _, err := insecure.Authenticate(ctx, serverAddr); err != nil {
			t.Fatalf("allowInsecure auth: %v", err)
		}
		// Expired leaf: fails even with the CA pool.
		expiredAddr := startHy2ServerB(t, certs, certs.expired, hy2RigAuth, nil)
		if _, err := good.Authenticate(ctx, expiredAddr); err == nil {
			t.Fatal("expired cert accepted")
		}
		// Wrong-host leaf: fails.
		wrongHostAddr := startHy2ServerB(t, certs, certs.wrongHost, hy2RigAuth, nil)
		if _, err := good.Authenticate(ctx, wrongHostAddr); err == nil {
			t.Fatal("wrong-host leaf accepted")
		}
	})

	t.Run("pin-forms", func(t *testing.T) {
		serverAddr := startHy2ServerB(t, certs, certs.certPath, hy2RigAuth, nil)
		derBlock, _ := pem.Decode(mustReadFile(t, certs.certPath))
		leaf, err := x509.ParseCertificate(derBlock.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		derPin := hex.EncodeToString(hashBytes(leaf.Raw))
		spkiPin := base64.StdEncoding.EncodeToString(hashBytes(leaf.RawSubjectPublicKeyInfo))
		// Both stored dialects verify (S1 disposition).
		for name, pin := range map[string]string{"der-hex": derPin, "spki-base64": spkiPin} {
			c := hy2RigClient(t, certs, func(cfg *hysteria2.Config) { cfg.PinSHA256 = pin })
			if _, err := c.Authenticate(ctx, serverAddr); err != nil {
				t.Errorf("pin %s: correct pin rejected: %v", name, err)
			}
		}
		// A wrong pin fails even though the chain verifies.
		bad := hy2RigClient(t, certs, func(cfg *hysteria2.Config) {
			cfg.PinSHA256 = hex.EncodeToString(make([]byte, 32))
		})
		if _, err := bad.Authenticate(ctx, serverAddr); err == nil {
			t.Fatal("wrong pin accepted")
		}
		// Cross-dialect trap: the SPKI hash carried in hex
		// shape is read as a DER pin and must fail (S0 item
		// 11's silent-mix hazard, refused by construction).
		cross := hy2RigClient(t, certs, func(cfg *hysteria2.Config) {
			cfg.PinSHA256 = hex.EncodeToString(hashBytes(leaf.RawSubjectPublicKeyInfo))
		})
		if _, err := cross.Authenticate(ctx, serverAddr); err == nil {
			t.Fatal("SPKI hash in DER shape accepted (cross-dialect confusion)")
		}
	})

	t.Run("obfs-wrong-password", func(t *testing.T) {
		serverAddr := startHy2ServerA(t, certs, hy2RigAuth, hy2ObfsYAML)
		client := hy2RigClient(t, certs, func(c *hysteria2.Config) {
			c.ObfsType, c.ObfsPassword = "salamander", "wrong-obfs-password"
		})
		ctx2, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		// S0 item 9: a wrong obfs password is silence (the
		// server drops undecodable packets) - the failure
		// form is a timeout, and it must be a failure.
		if _, err := client.Authenticate(ctx2, serverAddr); err == nil {
			t.Fatal("wrong obfs password authenticated")
		}
	})

	t.Run("tcp-to-closed-target-errors", func(t *testing.T) {
		serverAddr := startHy2ServerA(t, certs, hy2RigAuth, "")
		client := hy2RigClient(t, certs, nil)
		// Port 1 on loopback is closed: the server's
		// TCPResponse must be Error, and the engine must
		// surface it on read - never as payload bytes (the
		// result-layer termination discipline).
		conn, err := client.DialTCP(ctx, serverAddr, shadowsocks.Addr{Host: "127.0.0.1", Port: 1})
		if err != nil {
			return // refusal at dial time is an equally honest form
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := conn.Read(make([]byte, 64)); err == nil {
			t.Fatal("read from a closed target succeeded - TCPResponse Error was not surfaced")
		}
	})

	t.Run("udp-disabled-node-refused", func(t *testing.T) {
		client := hy2RigClient(t, certs, func(c *hysteria2.Config) { c.UDPEnabled = false })
		if _, err := client.DialUDP(ctx, "127.0.0.1:1"); err == nil {
			t.Fatal("DialUDP on a udp=false node succeeded")
		}
	})
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hashBytes(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}
