package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDesktopScopeUsesReviewedExternalRulesWithoutPublicEdgeBehavior(t *testing.T) {
	cfg, rt, err := standaloneFixture(t, "local_tun", "", map[string]any{"ruleScope": "desktop"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UDPListen != (listenCfg{"127.0.0.1", 11053, "local"}) ||
		cfg.DoHListen != (listenCfg{"127.0.0.1", 18053, "local"}) ||
		cfg.PublicDoHListen != nil || cfg.PublicDNSListen.Port != 0 || cfg.DoTListen.Port != 0 {
		t.Fatal("reviewed desktop scope must stay within the loopback preset")
	}
	rt.rules = []routingRule{
		{ID: "external-first", Text: "reviewed.example", Match: "suffix", Through: []string{"vusa", "vpn2"}, Conditions: []string{"externalDns"}},
		{ID: "external-second", Text: "reviewed.example", Match: "suffix", Through: []string{"direct"}, Conditions: []string{"externalDns"}},
		{ID: "private-more-specific", Text: "test.reviewed.example", Match: "exact", Through: []string{"direct"}, Conditions: []string{"internalDns"}},
		{ID: "private-only", Text: "private.example", Match: "suffix", Through: []string{"vpn2"}, Conditions: []string{"internalDns"}},
	}
	rt.proxyDomains["legacy-lan.example"] = true
	rt.localDefaultRoute = "proxy"
	for _, tc := range []struct{ name, want string }{
		{"reviewed.example", "proxy"},
		{"test.reviewed.example", "proxy"},
		{"private.example", "direct"},
		{"legacy-lan.example", "direct"},
		{"unreviewed.example", "direct"},
	} {
		if got := rt.routeFor(tc.name, "local"); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
	query := dnsAQuery("reviewed.example", 0x8182)
	answer, err := rt.resolve(query, "fixture", "local-udp", "127.0.0.1", cfg.UDPListen.Profile)
	if err != nil {
		t.Fatal(err)
	}
	if got := firstA(t, answer); got != "203.0.113.1" {
		t.Fatalf("got %s, expected the standalone synthetic address", got)
	}
	if len(rt.edgeAllowedIPs) != 0 {
		t.Fatal("desktop lookup must not grant public edge access")
	}
}

func TestOldStandaloneScopeAndPublicDecisionStayUnchanged(t *testing.T) {
	for _, preset := range []map[string]any{nil, {"ruleScope": "local"}} {
		_, rt, err := standaloneFixture(t, "local_tun", "", preset)
		if err != nil {
			t.Fatal(err)
		}
		if got := rt.routeFor("selected.example", "local"); got != "proxy" {
			t.Fatalf("legacy standalone lost its internal DNS scope: %s", got)
		}
	}
	if route, _ := routeFromRules("private.example", "public", []routingRule{
		{Text: "private.example", Match: "exact", Through: []string{"vusa"}, Conditions: []string{"internalDns"}},
	}); route != "direct" {
		t.Fatalf("public internal fallback changed: %s", route)
	}
}

func TestDesktopScopeRejectsGatewaySyncAndCrossScopeReload(t *testing.T) {
	if _, _, err := standaloneFixture(t, "local_tun", "", map[string]any{"ruleScope": "public"}); err == nil {
		t.Fatal("invalid rule scope allowed")
	}
	write := func(name, document string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(document), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	t.Setenv("SMARTDNS_STATE_DIR", t.TempDir())
	withSync := write("with-sync.json", `{"standaloneDns":{"dnsPort":12053,"answerMode":"local_tun","ruleScope":"desktop"},"sync":{"url":"https://sync.example.test"}}`)
	if _, _, err := loadConfig(withSync); err == nil {
		t.Fatal("desktop scope must never inherit gateway policy/client sync")
	}
	local := write("local.json", `{"standaloneDns":{"dnsPort":12053,"answerMode":"local_tun"}}`)
	desktop := write("desktop.json", `{"standaloneDns":{"dnsPort":12053,"answerMode":"local_tun","ruleScope":"desktop"}}`)
	for _, pair := range [][2]string{{local, desktop}, {desktop, local}} {
		_, rt, err := loadConfig(pair[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := rt.reloadPolicy(pair[1]); err == nil {
			t.Fatal("policy-only reload allowed a listener rule-scope change")
		}
	}
}
