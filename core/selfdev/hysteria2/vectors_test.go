package hysteria2

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"openproxy/core/selfdev/shadowsocks"
)

// TestVectors is the engine-side third check of the frozen
// vector set (spec section 6): the generator (independent
// Go) produced vectors.json, crosscheck.py (independent
// Python) recomputed every expectation, and this test now
// runs the ENGINE's own assembly/parsing code against the
// same frozen bytes. The engine's code was written
// separately from the generator's; agreement of all three
// is the evidence.
type vecFile struct {
	Version int `json:"version"`
	Vectors []struct {
		ID       string         `json:"id"`
		Priority string         `json:"priority"`
		Category string         `json:"category"`
		Inputs   map[string]any `json:"inputs"`
		Expect   map[string]any `json:"expect"`
	} `json:"vectors"`
}

func loadVectors(t *testing.T) vecFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatalf("read vectors.json: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var vf vecFile
	if err := dec.Decode(&vf); err != nil {
		t.Fatalf("decode vectors.json: %v", err)
	}
	if len(vf.Vectors) == 0 {
		t.Fatal("vectors.json carries no vectors")
	}
	return vf
}

func num(m map[string]any, key string) int64 {
	n, ok := m[key].(json.Number)
	if !ok {
		return 0
	}
	v, _ := n.Int64()
	return v
}

func hxDec(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

func TestVectors(t *testing.T) {
	vf := loadVectors(t)
	seen := map[string]int{}
	for _, v := range vf.Vectors {
		seen[v.Category]++
		switch v.Category {
		case "salamander":
			salt := hxDec(v.Inputs["salt"].(string))
			payload := hxDec(v.Inputs["payload"].(string))
			got := append(append([]byte{}, salt...),
				SalamanderTransform(v.Inputs["password"].(string), salt, payload)...)
			if hex.EncodeToString(got) != v.Expect["wire"].(string) {
				t.Errorf("%s: engine salamander wire = %x, want %s", v.ID, got, v.Expect["wire"])
			}
		case "varint":
			val := uint64(num(v.Inputs, "value"))
			got := appendVarint(nil, val)
			if hex.EncodeToString(got) != v.Expect["bytes"].(string) {
				t.Errorf("%s: engine varint(%d) = %x, want %s", v.ID, val, got, v.Expect["bytes"])
			}
			back, n, err := parseVarint(got)
			if err != nil || back != val || n != len(got) {
				t.Errorf("%s: engine parseVarint roundtrip = %d,%d,%v", v.ID, back, n, err)
			}
		case "tcprequest":
			target := shadowsocks.Addr{Host: v.Inputs["host"].(string), Port: int(num(v.Inputs, "port"))}
			got := BuildTCPRequest(target, hxDec(v.Inputs["padding"].(string)))
			if hex.EncodeToString(got) != v.Expect["bytes"].(string) {
				t.Errorf("%s: engine TCPRequest = %x, want %s", v.ID, got, v.Expect["bytes"])
			}
		case "tcpresponse":
			resp, err := parseTCPResponse(bytes.NewReader(hxDec(v.Inputs["wire"].(string))))
			if err != nil {
				t.Errorf("%s: engine parseTCPResponse error: %v", v.ID, err)
			} else if int64(resp.Status) != num(v.Expect, "status") || resp.Message != v.Expect["message"].(string) {
				t.Errorf("%s: engine TCPResponse = %+v, want status %d message %q",
					v.ID, resp, num(v.Expect, "status"), v.Expect["message"])
			}
		case "tcpresponse-negative":
			if _, err := parseTCPResponse(bytes.NewReader(hxDec(v.Inputs["wire"].(string)))); err == nil {
				t.Errorf("%s: engine accepted a truncated/lying TCPResponse", v.ID)
			}
		case "udpmessage":
			addr := v.Inputs["addr"].(string)
			payload := hxDec(v.Inputs["payload"].(string))
			got := BuildUDPMessage(uint32(num(v.Inputs, "session")), uint16(num(v.Inputs, "packet")),
				uint8(num(v.Inputs, "fragID")), uint8(num(v.Inputs, "fragCount")), addr, payload)
			if hex.EncodeToString(got) != v.Expect["bytes"].(string) {
				t.Errorf("%s: engine UDPMessage = %x, want %s", v.ID, got, v.Expect["bytes"])
			}
			m, err := ParseUDPMessage(got)
			if err != nil {
				t.Errorf("%s: engine ParseUDPMessage error: %v", v.ID, err)
			} else if m.SessionID != uint32(num(v.Inputs, "session")) || m.Addr != addr ||
				!bytes.Equal(m.Payload, payload) {
				t.Errorf("%s: engine parsed UDPMessage = %+v", v.ID, m)
			}
		case "udpmessage-negative":
			if _, err := ParseUDPMessage(hxDec(v.Inputs["wire"].(string))); err == nil {
				t.Errorf("%s: engine accepted a malformed UDPMessage", v.ID)
			}
		case "auth":
			req, _ := buildAuthRequest(context.Background(), v.Inputs["auth"].(string))
			if req.Method != v.Expect["method"].(string) || req.URL.Path != v.Expect["path"].(string) ||
				req.Host != v.Expect["host"].(string) {
				t.Errorf("%s: auth request line = %s %s host %s", v.ID, req.Method, req.URL.Path, req.Host)
			}
			if got := req.Header.Get("Hysteria-Auth"); got != v.Expect["hysteria-auth"].(string) {
				t.Errorf("%s: Hysteria-Auth = %q, want %q", v.ID, got, v.Expect["hysteria-auth"])
			}
			if got := req.Header.Get("Hysteria-CC-RX"); got != v.Expect["hysteria-cc-rx"].(string) {
				t.Errorf("%s: Hysteria-CC-RX = %q, want %q (S0: always 0)", v.ID, got, v.Expect["hysteria-cc-rx"])
			}
			pad := req.Header.Get("Hysteria-Padding")
			if int64(len(pad)) < num(v.Expect, "padding-min") || int64(len(pad)) >= num(v.Expect, "padding-max") {
				t.Errorf("%s: padding length %d outside [%d,%d)", v.ID, len(pad),
					num(v.Expect, "padding-min"), num(v.Expect, "padding-max"))
			}
			// Two requests must not share a padding length
			// with any reliability - the field is random by
			// design; check only that the generator produces
			// syntactically valid header values.
			req2, _ := buildAuthRequest(context.Background(), "x")
			if req2.Header.Get("Hysteria-Padding") == "" {
				t.Error("second auth request carries no padding")
			}
		default:
			t.Errorf("%s: unknown category %q", v.ID, v.Category)
		}
	}
	t.Logf("vectors: %d total, by category %v", len(vf.Vectors), seen)
	_ = strconv.Itoa // (kept: port formatting in failure messages)
}
