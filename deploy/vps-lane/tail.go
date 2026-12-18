package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"syscall"
	"time"
)

type tailConfig struct {
	Routes map[string]string   `json:"routes"`
	Direct map[string][]string `json:"direct"`
}

var configuredTail tailConfig

func parseTailConfig(raw []byte) (tailConfig, error) {
	var config tailConfig
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return config, fmt.Errorf("invalid tail route configuration")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return config, fmt.Errorf("invalid trailing tail route configuration")
	}
	if len(config.Routes) == 0 && len(config.Direct) == 0 {
		return config, fmt.Errorf("tail routes must be explicitly configured")
	}
	_, tailnet, _ := net.ParseCIDR("100.64.0.0/10")
	for source, destination := range config.Routes {
		if net.ParseIP(source) == nil || !tailnet.Contains(net.ParseIP(destination)) {
			return config, fmt.Errorf("tail route requires an IP source and tailnet destination")
		}
	}
	for host, ports := range config.Direct {
		if !tailnet.Contains(net.ParseIP(host)) || len(ports) == 0 {
			return config, fmt.Errorf("direct tail route requires a tailnet address and ports")
		}
		for _, rawPort := range ports {
			port, err := strconv.Atoi(rawPort)
			if err != nil || port < 1 || port > 65535 {
				return config, fmt.Errorf("invalid direct tail route port")
			}
		}
	}
	return config, nil
}

func init() {
	// Metadata admission must not initialize a private dataplane configuration.
	if len(os.Args) == 3 && os.Args[1] == "engine-version" && os.Args[2] == "--json" {
		return
	}
	path, explicit := os.LookupEnv("VPN_LANE_TAIL_CONFIG")
	if !explicit && os.Getenv("HAOS_TAIL") != "1" {
		return
	}
	if explicit && path == "" {
		log.Fatal("VPN_LANE_TAIL_CONFIG must name a file")
	}
	if !explicit {
		path = "/lane/tail-config.json"
	}
	file, err := openRegular(nil, path, syscall.O_RDONLY, 0, false)
	if err != nil {
		log.Fatal("cannot read private tail route configuration")
	}
	raw, err := io.ReadAll(io.LimitReader(file, ipcLimit+1))
	file.Close()
	if err != nil || len(raw) > ipcLimit {
		log.Fatal("private tail route configuration is unreadable or too large")
	}
	configuredTail, err = parseTailConfig(raw)
	if err != nil {
		log.Fatal(err)
	}
}

func tailDestination(host, port string) string {
	for _, allowedPort := range configuredTail.Direct[host] {
		if port == allowedPort {
			return host
		}
	}
	return configuredTail.Routes[host]
}

// HAOS uses userspace networking. The installer supplies private routing
// data separately from this binary; unconfigured destinations are refused.
func serveTail(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || r.Method != "CONNECT" {
		http.Error(w, "unknown destination", 400)
		return
	}
	tail := tailDestination(host, port)
	if tail == "" {
		http.Error(w, "unknown destination", 400)
		return
	}
	upstream, err := net.DialTimeout("unix", "/tailscale/tailscaled.sock", time.Second)
	if err != nil {
		http.Error(w, "tailscaled unavailable", 502)
		return
	}
	defer upstream.Close()
	upstream.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(upstream, "POST /localapi/v0/dial HTTP/1.1\r\nHost: local-tailscaled.sock\r\nUpgrade: ts-dial\r\nConnection: upgrade\r\nDial-Network: tcp\r\nDial-Host: %s\r\nDial-Port: %s\r\nContent-Length: 0\r\n\r\n", tail, port)
	reader := bufio.NewReader(upstream)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil || resp.StatusCode != 101 {
		http.Error(w, "tailnet dial failed", 502)
		return
	}
	upstream.SetDeadline(time.Time{})
	client, buffer, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	fmt.Fprint(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go func() { io.Copy(upstream, buffer); upstream.(*net.UnixConn).CloseWrite() }()
	io.Copy(client, reader)
}
