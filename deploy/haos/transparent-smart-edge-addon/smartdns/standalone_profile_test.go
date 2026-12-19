package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func standaloneFixture(t *testing.T, mode, edge string, override map[string]any) (*config, *runtime, error) {
	t.Helper()
	t.Setenv("SMARTDNS_STATE_DIR", t.TempDir())
	preset := map[string]any{"dnsPort": 11053, "dohPort": 18053, "answerMode": mode}
	if edge != "" {
		preset["edgeIPv4"] = edge
	}
	for k, v := range override {
		preset[k] = v
	}
	document := map[string]any{
		"standaloneDns":     preset,
		"udpListen":         map[string]any{"host": "0.0.0.0", "port": 53},
		"publicDnsListen":   map[string]any{"host": "0.0.0.0", "port": 5354},
		"loopbackDnsListen": map[string]any{"host": "127.0.0.1", "port": 9053},
		"publicDohListen":   map[string]any{"host": "0.0.0.0", "port": 443},
		"tls":               map[string]any{"certFile": "not-used", "keyFile": "not-used"},
		"proxyProtocol":     true,
		"edgeProfiles": map[string]any{
			"local":  map[string]any{"enabled": true, "ipv4": "10.77.0.10", "ttl": 5},
			"public": map[string]any{"enabled": true, "ipv4": "192.168.2.3", "ttl": 5},
		},
		"defaultClientId": "fixture",
		"clients":         map[string]any{"fixture": map[string]any{"enabled": true}},
		"rules": []routingRule{
			{Text: "selected.example", Match: "suffix", Through: []string{"vpn2"}, Conditions: []string{"internalDns"}},
		},
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return loadConfig(path)
}

func TestStandaloneResolverKeepsAnswerModesSeparate(t *testing.T) {
	for _, tc := range []struct{ mode, edge, want string }{
		{"upstream_only", "", "192.0.2.9"},
		{"reachable_edge", "192.168.2.44", "192.168.2.44"},
		{"local_tun", "", "203.0.113.1"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			cfg, rt, err := standaloneFixture(t, tc.mode, tc.edge, nil)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.UDPListen != (listenCfg{"127.0.0.1", 11053, "local"}) ||
				cfg.DoHListen != (listenCfg{"127.0.0.1", 18053, "local"}) ||
				cfg.PublicDNSListen.Port != 0 || cfg.LoopbackDNSListen.Port != 0 || cfg.PublicDoHListen != nil ||
				cfg.TLS != (tlsCfg{}) || cfg.ProxyProtocol {
				t.Fatal("standalone did not confine listeners to loopback")
			}
			upstream, _ := auditHTTP(t, func(q []byte) []byte {
				question, err := parseQuestion(q)
				if err != nil {
					return makeErrorResponse(q, 1)
				}
				return makeAResponse(q, question, []string{"192.0.2.9"}, 5)
			})
			rt.proxyResolver = upstream
			previous := currentConfig
			currentConfig = cfg
			t.Cleanup(func() { currentConfig = previous })
			query := dnsAQuery("selected.example", 0x8113)
			for _, proto := range []string{"local-tcp", "local-udp"} {
				ans, err := rt.resolve(query, "fixture", proto, "127.0.0.1", cfg.UDPListen.Profile)
				if err != nil || len(ans) < 12 {
					t.Fatalf("%s: %v", proto, err)
				}
				if ip := firstA(t, ans); ip != tc.want {
					t.Fatalf("%s: A = %s want %s", proto, ip, tc.want)
				}
			}
			server := &dohServer{rt: rt}
			for _, request := range []struct {
				method, path string
				want         int
			}{
				{http.MethodGet, "/status", http.StatusNotFound},
				{http.MethodGet, "/edge-allowlist", http.StatusNotFound},
				{http.MethodPost, "/dns-query/unknown", http.StatusForbidden},
				{http.MethodDelete, "/dns-query/fixture", http.StatusMethodNotAllowed},
			} {
				res := httptest.NewRecorder()
				server.ServeHTTP(res, httptest.NewRequest(request.method, request.path, bytes.NewReader(query)))
				if res.Code != request.want {
					t.Fatalf("%s %s: got DoH status %d, want %d", request.method, request.path, res.Code, request.want)
				}
			}
			res := httptest.NewRecorder()
			server.ServeHTTP(res, httptest.NewRequest(http.MethodPost, "/dns-query/fixture", bytes.NewReader(query)))
			if res.Code != http.StatusOK {
				t.Fatalf("DoH status %d", res.Code)
			}
			if ip := firstA(t, res.Body.Bytes()); ip != tc.want {
				t.Fatalf("DoH: A = %s want %s", ip, tc.want)
			}
			if tc.mode != "upstream_only" {
				for _, typ := range []uint16{28, 64, 65} {
					query := bytes.Clone(query)
					binary.BigEndian.PutUint16(query[len(query)-4:], typ)
					ans, err := rt.resolve(query, "fixture", "local-tcp", "127.0.0.1", "local")
					if err != nil || len(ans) < 12 || ans[3]&15 != 0 || binary.BigEndian.Uint16(ans[6:]) != 0 {
						t.Fatalf("type %d must be NODATA, got %x %v", typ, ans, err)
					}
				}
			}
		})
	}
}

func TestStandaloneResolverRejectsAmbiguousScope(t *testing.T) {
	for _, tc := range []struct {
		mode, edge string
		override   map[string]any
	}{
		{"", "", nil},
		{"reachable_edge", "", nil},
		{"reachable_edge", "203.0.113.1", nil},
		{"reachable_edge", "198.18.0.1", nil},
		{"reachable_edge", "127.0.0.1", nil},
		{"local_tun", "10.77.0.10", nil},
		{"upstream_only", "10.77.0.10", nil},
		{"upstream_only", "", map[string]any{"host": "0.0.0.0"}},
		{"upstream_only", "", map[string]any{"dnsPort": 0}},
		{"upstream_only", "", map[string]any{"dohPort": 11053}},
	} {
		if _, _, err := standaloneFixture(t, tc.mode, tc.edge, tc.override); err == nil {
			t.Errorf("unexpected admission for %+v", tc)
		}
	}
}
