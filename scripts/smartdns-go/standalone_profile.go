package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
)

// This projection only selects listeners and where selected DNS answers point.
// The shared resolver continues to make all per-name policy decisions.
type standaloneDNSPlan struct {
	answerMode   string
	dns, doh     listenCfg
	edge         *smartEdge
	desktopRules bool
}

func parseStandaloneDNS(raw json.RawMessage) (*standaloneDNSPlan, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var preset *struct {
		Host       string          `json:"host"`
		DNSPort    int             `json:"dnsPort"`
		DoHPort    int             `json:"dohPort"`
		AnswerMode string          `json:"answerMode"`
		EdgeIPv4   string          `json:"edgeIPv4"`
		RuleScope  json.RawMessage `json:"ruleScope"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&preset); err != nil {
		return nil, fmt.Errorf("standaloneDns: %w", err)
	}
	if preset == nil {
		return nil, errors.New("standaloneDns must be an object")
	}
	host := preset.Host
	if host == "" {
		host = "127.0.0.1"
	}
	if host != "127.0.0.1" && host != "::1" {
		return nil, errors.New("standaloneDns.host must be 127.0.0.1 or ::1")
	}
	if preset.DNSPort < 1 || preset.DNSPort > 65535 ||
		preset.DoHPort < 0 || preset.DoHPort > 65535 || preset.DoHPort == preset.DNSPort {
		return nil, errors.New("invalid or overlapping standaloneDns ports")
	}

	var scope string
	if len(preset.RuleScope) > 0 {
		if err := json.Unmarshal(preset.RuleScope, &scope); err != nil || (scope != "local" && scope != "desktop") {
			return nil, errors.New("standaloneDns.ruleScope must be local or desktop")
		}
	}

	address := ""
	switch preset.AnswerMode {
	case "upstream_only":
		if preset.EdgeIPv4 != "" {
			return nil, errors.New("standaloneDns upstream_only cannot set edgeIPv4")
		}
	case "reachable_edge":
		ip, err := netip.ParseAddr(preset.EdgeIPv4)
		if err != nil || !standaloneRealEdge(ip) {
			return nil, errors.New("standaloneDns requires a non-synthetic, unicast edgeIPv4")
		}
		address = ip.String()
	case "local_tun":
		if preset.EdgeIPv4 != "" {
			return nil, errors.New("standaloneDns local_tun uses only its fixed synthetic address")
		}
		address = "203.0.113.1"
	default:
		return nil, errors.New("invalid or missing standaloneDns.answerMode")
	}

	plan := &standaloneDNSPlan{
		answerMode:   preset.AnswerMode,
		desktopRules: scope == "desktop",
		dns:          listenCfg{Host: host, Port: preset.DNSPort, Profile: "local"},
		doh:          listenCfg{Host: host, Port: preset.DoHPort, Profile: "local"},
	}
	if address != "" {
		plan.edge = &smartEdge{Enabled: true, IPv4: address, TTL: 5}
	}
	return plan, nil
}

func standaloneRealEdge(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() {
		return false
	}
	// The LAN gateway may be a private address. Documentation and fake-IP
	// ranges may never be labeled as a real edge in this preset.
	a := ip.As4()
	return a[0] != 0 && a[0] < 224 &&
		!(a[0] == 192 && a[1] == 0 && a[2] == 2) &&
		!(a[0] == 198 && (a[1] == 18 || a[1] == 19 || a[1] == 51 && a[2] == 100)) &&
		!(a[0] == 203 && a[1] == 0 && a[2] == 113)
}

const (
	standaloneProbeName = "bez-smart-dns.invalid"
	standaloneProbeIPv4 = "127.0.0.1"
)

// A readiness result proves only that the expected local DNS process responds.
func standaloneDNSProbe(query []byte, q *question) []byte {
	if q.QClass != 1 || normalizeName(q.Name) != standaloneProbeName {
		return nil
	}
	if q.QType == 1 {
		return makeAResponse(query, q, []string{standaloneProbeIPv4}, 0)
	}
	return makeNoAnswerResponse(query)
}
