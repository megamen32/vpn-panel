package main

import (
	"errors"
	"io"
	"os"
)

const maxPreflightConfigBytes = 4 << 20

type standaloneConfigCheck struct {
	SchemaVersion int    `json:"schema_version"`
	ListenHost    string `json:"listen_host"`
	DNSPort       int    `json:"dns_port"`
	DoHPort       int    `json:"doh_port"`
	AnswerMode    string `json:"answer_mode"`
	RuleScope     string `json:"rule_scope"`
	ProbeName     string `json:"probe_name"`
	ProbeIPv4     string `json:"probe_ipv4"`
}

// Only the named candidate file is read. In particular, do not call
// loadConfig: that also restores the durable policy for non-desktop modes.
func checkStandaloneConfig(path string) (standaloneConfigCheck, error) {
	info, err := os.Stat(path)
	if err != nil {
		return standaloneConfigCheck{}, errors.New("cannot read configuration file")
	}
	if !info.Mode().IsRegular() || info.Size() > maxPreflightConfigBytes {
		return standaloneConfigCheck{}, errors.New("configuration must be a regular file of at most 4 MiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return standaloneConfigCheck{}, errors.New("cannot read configuration file")
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxPreflightConfigBytes {
		return standaloneConfigCheck{}, errors.New("configuration must be a regular file of at most 4 MiB")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxPreflightConfigBytes+1))
	if err != nil || len(raw) > maxPreflightConfigBytes {
		return standaloneConfigCheck{}, errors.New("cannot read bounded configuration")
	}
	return planStandaloneConfigCheck(raw)
}

func planStandaloneConfigCheck(raw []byte) (standaloneConfigCheck, error) {
	cfg, rt, err := parseConfig(raw)
	if err != nil {
		// Parser errors can contain option names, paths or private values.
		return standaloneConfigCheck{}, errors.New("invalid resolver configuration")
	}
	if !cfg.StandaloneDNS {
		return standaloneConfigCheck{}, errors.New("standalone resolver preset required")
	}
	id := rt.clientForIP(cfg.UDPListen.Host, cfg.DefaultClientID)
	if _, enabled := rt.lookupClient(id); id == "" || !enabled {
		return standaloneConfigCheck{}, errors.New("loopback resolver has no enabled probe client")
	}
	scope := "local"
	if cfg.DesktopDNSRules {
		scope = "desktop"
	}
	return standaloneConfigCheck{
		SchemaVersion: 1,
		ListenHost:    cfg.UDPListen.Host,
		DNSPort:       cfg.UDPListen.Port,
		DoHPort:       cfg.DoHListen.Port,
		AnswerMode:    cfg.StandaloneAnswerMode,
		RuleScope:     scope,
		ProbeName:     standaloneProbeName,
		ProbeIPv4:     standaloneProbeIPv4,
	}, nil
}
