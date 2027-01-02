package selfdev

import (
	"strings"
	"testing"

	"openproxy/core/singbox"
	"openproxy/core/specnode"
)

func ssNode(method, password string) *specnode.Node {
	return &specnode.Node{
		SchemaVersion: "1.0",
		ID:            "n1",
		Protocol:      "shadowsocks",
		Server:        "127.0.0.1",
		Port:          8388,
		Shadowsocks:   &specnode.CredShadowsocks{Method: method, Password: password},
	}
}

func vmessNode(cipher string) *specnode.Node {
	aid := 0
	return &specnode.Node{
		SchemaVersion: "1.0",
		ID:            "n3",
		Protocol:      "vmess",
		Server:        "127.0.0.1",
		Port:          10086,
		UDP:           true,
		VMess:         &specnode.CredVMess{UUID: "40732040-0000-4000-8000-000000000001", AlterId: &aid, Cipher: cipher},
	}
}

func vlessNode() *specnode.Node {
	return &specnode.Node{
		SchemaVersion: "1.0",
		ID:            "n4",
		Protocol:      "vless",
		Server:        "127.0.0.1",
		Port:          10087,
		UDP:           true,
		VLESS:         &specnode.CredVLESS{UUID: "40732040-0000-4000-8000-000000000003"},
	}
}

func hy2Node() *specnode.Node {
	return &specnode.Node{
		SchemaVersion: "1.0",
		ID:            "n5",
		Protocol:      "hysteria2",
		Server:        "127.0.0.1",
		Port:          36712,
		UDP:           true,
		Hysteria2:     &specnode.CredHysteria2{Auth: "auth-value"},
	}
}

func trojanNode(password string) *specnode.Node {
	return &specnode.Node{
		SchemaVersion: "1.0",
		ID:            "n2",
		Protocol:      "trojan",
		Server:        "127.0.0.1",
		Port:          443,
		Security:      &specnode.Security{Type: "tls"},
		Trojan:        &specnode.CredTrojan{Password: password},
	}
}

func TestSelfdevEligible(t *testing.T) {
	cases := []struct {
		name string
		node *specnode.Node
		want bool
		why  string
	}{
		{"eligible 2017", ssNode("aes-256-gcm", "pw"), true, ""},
		{"eligible 2022", ssNode("2022-blake3-aes-128-gcm", "AAECAwQFBgcICQoLDA0ODw=="), true, ""},
		{"legacy method", ssNode("aes-256-cfb", "pw"), false, "method outside"},
		{"plugin", func() *specnode.Node {
			n := ssNode("aes-256-gcm", "pw")
			n.Shadowsocks.Plugin = "v2ray-plugin"
			return n
		}(), false, "plugin transport"},
		{"multi psk", ssNode("2022-blake3-aes-256-gcm", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="), false, "multi-segment PSK"},
		{"not shadowsocks", &specnode.Node{Protocol: "trojan"}, false, "missing trojan credentials"},
		{"hysteria2 missing creds", &specnode.Node{Protocol: "hysteria2"}, false, "missing hysteria2 credentials"},
		{"not a self-developed protocol", &specnode.Node{Protocol: "tuic"}, false, "not a self-developed protocol"},
		{"vless missing creds", &specnode.Node{Protocol: "vless"}, false, "missing vless credentials"},
		{"vless eligible", vlessNode(), true, ""},
		{"vless encryption none eligible", func() *specnode.Node {
			n := vlessNode()
			n.VLESS.Encryption = "none"
			return n
		}(), true, ""},
		{"vless tls eligible", func() *specnode.Node {
			n := vlessNode()
			n.Security = &specnode.Security{Type: "tls", ServerName: "example.com"}
			return n
		}(), true, ""},
		{"vless bad uuid out", func() *specnode.Node {
			n := vlessNode()
			n.VLESS.UUID = "not-a-uuid"
			return n
		}(), false, "not a standard UUID"},
		{"vless flow vision out", func() *specnode.Node {
			n := vlessNode()
			n.VLESS.Flow = "xtls-rprx-vision"
			return n
		}(), false, "flow is out of scope"},
		{"vless flow udp443 out", func() *specnode.Node {
			n := vlessNode()
			n.VLESS.Flow = "xtls-rprx-vision-udp443"
			return n
		}(), false, "flow is out of scope"},
		{"vless encryption non-none out", func() *specnode.Node {
			n := vlessNode()
			n.VLESS.Encryption = "mlkem768x25519plus.native.600s.0123456789abcdef"
			return n
		}(), false, "encryption is not supported by either backend"},
		{"vless encryption unknown out", func() *specnode.Node {
			n := vlessNode()
			n.VLESS.Encryption = "auto"
			return n
		}(), false, "encryption is not supported by either backend"},
		{"vless reality out", func() *specnode.Node {
			n := vlessNode()
			n.Security = &specnode.Security{Type: "reality", PublicKey: "pk"}
			return n
		}(), false, "security type reality"},
		{"vless reality fields without reality out", func() *specnode.Node {
			n := vlessNode()
			n.Security = &specnode.Security{Type: "tls", PublicKey: "pk"}
			return n
		}(), false, "reality fields"},
		{"vless fp out", func() *specnode.Node {
			n := vlessNode()
			n.Security = &specnode.Security{Type: "tls", Fingerprint: "chrome"}
			return n
		}(), false, "uTLS fingerprint"},
		{"vless pin out", func() *specnode.Node {
			n := vlessNode()
			n.Security = &specnode.Security{Type: "tls", CertificatePinSHA256: "abc"}
			return n
		}(), false, "certificate pinning"},
		{"vless ws out", func() *specnode.Node {
			n := vlessNode()
			n.Transport = &specnode.Transport{Type: "ws", Path: "/ws"}
			return n
		}(), false, "out of scope"},
		{"vless grpc out", func() *specnode.Node {
			n := vlessNode()
			n.Transport = &specnode.Transport{Type: "grpc", ServiceName: "svc"}
			return n
		}(), false, "out of scope"},
		{"vless http header out", func() *specnode.Node {
			n := vlessNode()
			n.Transport = &specnode.Transport{Type: "tcp", HeaderType: "http"}
			return n
		}(), false, "header camouflage"},
		{"vless raw with transport fields", func() *specnode.Node {
			n := vlessNode()
			n.Transport = &specnode.Transport{Type: "tcp", Path: "/x"}
			return n
		}(), false, "transport fields"},
		{"vmess missing creds", &specnode.Node{Protocol: "vmess"}, false, "missing vmess credentials"},
		{"vmess eligible", vmessNode(""), true, ""},
		{"vmess eligible alterId nil", func() *specnode.Node {
			n := vmessNode("")
			n.VMess.AlterId = nil
			return n
		}(), true, ""},
		{"vmess legacy alterId out", func() *specnode.Node {
			n := vmessNode("")
			aid := 64
			n.VMess.AlterId = &aid
			return n
		}(), false, "legacy alterId"},
		{"vmess zero out", vmessNode("zero"), false, "cipher zero"},
		{"vmess none eligible", vmessNode("none"), true, ""},
		{"vmess bad cipher out", vmessNode("aes-128-cfb"), false, "cipher outside"},
		{"vmess bad uuid out", func() *specnode.Node {
			n := vmessNode("")
			n.VMess.UUID = "not-a-uuid"
			return n
		}(), false, "not a standard UUID"},
		{"vmess ws out", func() *specnode.Node {
			n := vmessNode("")
			n.Transport = &specnode.Transport{Type: "ws", Path: "/ws"}
			return n
		}(), false, "out of scope"},
		{"vmess tls eligible", func() *specnode.Node {
			n := vmessNode("")
			n.Security = &specnode.Security{Type: "tls", ServerName: "example.com"}
			return n
		}(), true, ""},
		{"vmess fp out", func() *specnode.Node {
			n := vmessNode("")
			n.Security = &specnode.Security{Type: "tls", Fingerprint: "chrome"}
			return n
		}(), false, "uTLS fingerprint"},
		{"vmess pin out", func() *specnode.Node {
			n := vmessNode("")
			n.Security = &specnode.Security{Type: "tls", CertificatePinSHA256: "abc"}
			return n
		}(), false, "certificate pinning"},
		{"vmess reality out", func() *specnode.Node {
			n := vmessNode("")
			n.Security = &specnode.Security{Type: "reality"}
			return n
		}(), false, "security type"},
		{"vmess http header out", func() *specnode.Node {
			n := vmessNode("")
			n.Transport = &specnode.Transport{Type: "tcp", HeaderType: "http"}
			return n
		}(), false, "header camouflage"},
		{"vmess raw with transport fields", func() *specnode.Node {
			n := vmessNode("")
			n.Transport = &specnode.Transport{Type: "tcp", Path: "/x"}
			return n
		}(), false, "transport fields"},
		{"missing creds", &specnode.Node{Protocol: "shadowsocks"}, false, "missing"},
		{"trojan eligible", trojanNode("pw"), true, ""},
		{"trojan ws out", func() *specnode.Node {
			n := trojanNode("pw")
			n.Transport = &specnode.Transport{Type: "ws", Path: "/ws"}
			return n
		}(), false, "out of scope"},
		{"trojan fp out", func() *specnode.Node {
			n := trojanNode("pw")
			n.Security.Fingerprint = "chrome"
			return n
		}(), false, "uTLS fingerprint"},
		{"trojan security missing", func() *specnode.Node {
			n := trojanNode("pw")
			n.Security = nil
			return n
		}(), false, "not tls"},
		{"trojan raw with transport fields", func() *specnode.Node {
			n := trojanNode("pw")
			n.Transport = &specnode.Transport{Type: "tcp", Path: "/x"}
			return n
		}(), false, "transport fields"},
		{"hy2 eligible bare", hy2Node(), true, ""},
		{"hy2 eligible salamander", func() *specnode.Node {
			n := hy2Node()
			n.Hysteria2.ObfsType = "salamander"
			n.Hysteria2.ObfsPassword = "obfs-pw"
			return n
		}(), true, ""},
		{"hy2 eligible with pin both dialects", func() *specnode.Node {
			n := hy2Node()
			n.Security = &specnode.Security{Type: "tls", CertificatePinSHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
			return n
		}(), true, ""},
		{"hy2 empty auth", func() *specnode.Node {
			n := hy2Node()
			n.Hysteria2.Auth = ""
			return n
		}(), false, "auth is empty"},
		{"hy2 salamander without password", func() *specnode.Node {
			n := hy2Node()
			n.Hysteria2.ObfsType = "salamander"
			return n
		}(), false, "without an obfs password"},
		{"hy2 gecko out (own reason)", func() *specnode.Node {
			n := hy2Node()
			n.Hysteria2.ObfsType = "gecko"
			n.Hysteria2.ObfsPassword = "pw"
			return n
		}(), false, "gecko obfs is out of scope"},
		{"hy2 unknown obfs out", func() *specnode.Node {
			n := hy2Node()
			n.Hysteria2.ObfsType = "reed"
			n.Hysteria2.ObfsPassword = "pw"
			return n
		}(), false, "obfs type is out of scope"},
		{"hy2 port hopping out (own reason)", func() *specnode.Node {
			n := hy2Node()
			n.ExtraPorts = []string{"40000-50000"}
			return n
		}(), false, "port hopping"},
		{"hy2 fp out", func() *specnode.Node {
			n := hy2Node()
			n.Security = &specnode.Security{Type: "tls", Fingerprint: "chrome"}
			return n
		}(), false, "uTLS fingerprint"},
		{"hy2 reality security out", func() *specnode.Node {
			n := hy2Node()
			n.Security = &specnode.Security{Type: "reality"}
			return n
		}(), false, "security type reality"},
		{"hy2 reality fields out", func() *specnode.Node {
			n := hy2Node()
			n.Security = &specnode.Security{Type: "tls", PublicKey: "pk"}
			return n
		}(), false, "reality fields"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, why := selfdevEligible(tc.node)
			if ok != tc.want {
				t.Fatalf("eligible = %v (%s), want %v", ok, why, tc.want)
			}
			if !ok && !strings.Contains(why, tc.why) {
				t.Fatalf("reason %q does not mention %q", why, tc.why)
			}
		})
	}
}

func TestRoutePolicies(t *testing.T) {
	newAdapter := func(p Policy) *Adapter {
		return &Adapter{policy: p, pins: map[string]string{}}
	}
	node := ssNode("aes-256-gcm", "pw")

	if b, _ := newAdapter(PolicySingbox).route(node); b != BackendSingbox {
		t.Fatalf("singbox policy routed to %s", b)
	}
	if b, _ := newAdapter(PolicySelfdev).route(node); b != BackendSelfdev {
		t.Fatalf("selfdev policy routed to %s", b)
	}
	if b, _ := newAdapter(PolicyAuto).route(node); b != BackendSelfdev {
		t.Fatalf("auto policy routed to %s", b)
	}
	pluginNode := ssNode("aes-256-gcm", "pw")
	pluginNode.Shadowsocks.Plugin = "obfs-local"
	if b, r := newAdapter(PolicySelfdev).route(pluginNode); b != BackendSingbox || !strings.Contains(r, "plugin") {
		t.Fatalf("plugin node under selfdev policy = %s (%s)", b, r)
	}
}

func TestAutoPinning(t *testing.T) {
	a := &Adapter{policy: PolicyAuto, pins: map[string]string{}}
	node := ssNode("aes-256-gcm", "pw")
	if b, _ := a.route(node); b != BackendSelfdev {
		t.Fatalf("before pin: %s", b)
	}
	a.pin(node)
	if b, r := a.route(node); b != BackendSingbox || !strings.Contains(r, "pinned") {
		t.Fatalf("after pin: %s (%s)", b, r)
	}
	// Node data changes: the pin stops applying.
	changed := ssNode("aes-256-gcm", "other-password")
	changed.ID = node.ID
	if b, _ := a.route(changed); b != BackendSelfdev {
		t.Fatalf("after node change: %s", b)
	}
	// Manual reset clears the pin for the unchanged node too.
	a.ResetPins()
	if b, _ := a.route(node); b != BackendSelfdev {
		t.Fatalf("after reset: %s", b)
	}
}

func TestCapabilitiesKernelID(t *testing.T) {
	a := New(singbox.New(singbox.Options{}), Options{})
	caps := a.Capabilities()
	if caps.KernelID != "selfdev" {
		t.Fatalf("KernelID = %q, want selfdev", caps.KernelID)
	}
	sbCaps := singbox.New(singbox.Options{}).Capabilities()
	if len(caps.Protocols) != len(sbCaps.Protocols) {
		t.Fatal("composite must report the sing-box union, nothing more")
	}
}
