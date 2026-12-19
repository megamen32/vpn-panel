package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestConfigPreflightMainChild(t *testing.T) {
	if os.Getenv("SMARTDNS_PREFLIGHT_TEST_CHILD") == "1" {
		os.Args = []string{os.Args[0], "--check-config"}
		main()
		os.Exit(0)
	}
}

func TestCheckConfigValidatesStandaloneWithoutLoadingStateOrSockets(t *testing.T) {
	// Occupied TCP and UDP sockets make a launch (rather than a preflight) fail.
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	port := tcp.Addr().(*net.TCPAddr).Port
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	dir := t.TempDir()
	configPath, statePath, cachePath := filepath.Join(dir, "config.json"), filepath.Join(dir, "state"), filepath.Join(dir, "cache")
	validConfig := func(scope string) map[string]any {
		return map[string]any{
			"standaloneDns":   map[string]any{"host": "127.0.0.1", "dnsPort": port, "answerMode": "local_tun", "ruleScope": scope},
			"defaultClientId": "confidential-client",
			"clients":         map[string]any{"confidential-client": map[string]any{"enabled": true}},
			"rules":           []routingRule{{Text: "confidential.example", Match: "exact", Through: []string{"vpn2"}, Conditions: []string{"externalDns"}}},
		}
	}
	check := func(document map[string]any) ([]byte, error) {
		t.Helper()
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(configPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConfigPreflightMainChild$")
		cmd.Env = append(os.Environ(),
			"SMARTDNS_PREFLIGHT_TEST_CHILD=1", "SMART_DNS_CONFIG="+configPath,
			"SMARTDNS_STATE_DIR="+statePath, "SMARTDNS_CACHE_FILE="+cachePath)
		out, err := cmd.CombinedOutput()
		if ctx.Err() != nil {
			t.Fatalf("preflight must exit promptly: %v, %s", ctx.Err(), out)
		}
		if bytes.Contains(out, []byte("confidential")) || bytes.Contains(out, []byte(configPath)) {
			t.Fatalf("preflight leaked input: %q", out)
		}
		for _, path := range []string{statePath, cachePath} {
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("preflight changed state: %s (%v)", path, err)
			}
		}
		return out, err
	}

	got, err := check(validConfig("desktop"))
	if err != nil {
		t.Fatalf("valid candidate rejected: %v %s", err, got)
	}
	want := fmt.Sprintf(`{"schema_version":1,"listen_host":"127.0.0.1","dns_port":%d,"doh_port":0,"answer_mode":"local_tun","rule_scope":"desktop","probe_name":"bez-smart-dns.invalid","probe_ipv4":"127.0.0.1"}`, port)
	var result, expected any
	if err := json.Unmarshal(got, &result); err != nil {
		t.Fatalf("preflight must output only JSON: %v %s", err, got)
	}
	if err := json.Unmarshal([]byte(want), &expected); err != nil || !reflect.DeepEqual(result, expected) {
		t.Fatalf("preflight mismatch: %s, want %s", got, want)
	}

	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"no preset", func(cfg map[string]any) { delete(cfg, "standaloneDns") }},
		{"wrong bind", func(cfg map[string]any) { cfg["standaloneDns"].(map[string]any)["host"] = "0.0.0.0" }},
		{"wrong rule scope", func(cfg map[string]any) { cfg["standaloneDns"].(map[string]any)["ruleScope"] = "confidential-scope" }},
		{"invalid answer mode", func(cfg map[string]any) { cfg["standaloneDns"].(map[string]any)["answerMode"] = "confidential-answer" }},
		{"unknown key", func(cfg map[string]any) { cfg["standaloneDns"].(map[string]any)["confidential-option"] = true }},
		{"gateway sync", func(cfg map[string]any) { cfg["sync"] = map[string]any{"url": "https://confidential.example"} }},
		{"disabled client", func(cfg map[string]any) {
			cfg["clients"] = map[string]any{"confidential-client": map[string]any{"enabled": false}}
		}},
		{"unknown peer mapping", func(cfg map[string]any) { cfg["clientsByIP"] = map[string]string{"127.0.0.1": "confidential-unknown"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := validConfig("desktop")
			tc.mutate(doc)
			if out, err := check(doc); err == nil || !bytes.Contains(out, []byte("config check")) {
				t.Fatalf("invalid candidate not rejected safely: %v %q", err, out)
			}
		})
	}
}
