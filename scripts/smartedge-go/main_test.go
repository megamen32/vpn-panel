package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseSNIRejectsTruncatedRecordsWithoutPanic(t *testing.T) {
	cases := [][]byte{
		{0x16, 0x03, 0x01, 0x00, 0x00},
		{0x16, 0x03, 0x01, 0x00, 0x01, 0x01},
		{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00},
	}
	for _, record := range cases {
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("parseSNI panicked for %x: %v", record, recovered)
				}
			}()
			if got := parseSNI(record); got != "" {
				t.Fatalf("parseSNI(%x) = %q, want empty", record, got)
			}
		}()
	}
}

func TestParseSNIReadsARealClientHello(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	tlsClient := tls.Client(client, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true})
	go func() { _ = tlsClient.Handshake() }()
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, readHelloMax)
	n, err := server.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got := parseSNI(buf[:n]); got != "example.com" {
		t.Fatalf("parseSNI(real ClientHello) = %q, want example.com", got)
	}
}

func TestResolveCachesSuccessfulIPv4Lookup(t *testing.T) {
	oldLookup := lookupIPv4
	oldTTL := dnsCacheTTL
	defer func() {
		lookupIPv4 = oldLookup
		dnsCacheTTL = oldTTL
		resolveMu.Lock()
		resolveCache = map[string]dnsCacheEntry{}
		resolveCalls = map[string]*dnsInflight{}
		resolveMu.Unlock()
	}()
	resolveMu.Lock()
	resolveCache = map[string]dnsCacheEntry{}
	resolveCalls = map[string]*dnsInflight{}
	resolveMu.Unlock()
	dnsCacheTTL = time.Minute
	lookups := 0
	lookupIPv4 = func(context.Context, string) ([]net.IP, error) {
		lookups++
		return []net.IP{net.IPv4(192, 0, 2, 10)}, nil
	}
	for i := 0; i < 3; i++ {
		ip, err := resolve("cache.example")
		if err != nil {
			t.Fatal(err)
		}
		if got := ip.String(); got != "192.0.2.10" {
			t.Fatalf("resolve = %s", got)
		}
	}
	if lookups != 1 {
		t.Fatalf("lookups = %d, want 1", lookups)
	}
}

func TestResolveCacheHitIsNotBlockedByAnotherHostnameLookup(t *testing.T) {
	oldLookup := lookupIPv4
	defer func() { lookupIPv4 = oldLookup }()
	resolveMu.Lock()
	resolveCache = map[string]dnsCacheEntry{
		"fast.example": {ip: net.IPv4(192, 0, 2, 20), expires: time.Now().Add(time.Minute)},
	}
	resolveCalls = map[string]*dnsInflight{}
	resolveMu.Unlock()
	started := make(chan struct{})
	release := make(chan struct{})
	lookupIPv4 = func(context.Context, string) ([]net.IP, error) {
		close(started)
		<-release
		return []net.IP{net.IPv4(192, 0, 2, 21)}, nil
	}
	done := make(chan struct{})
	go func() {
		_, _ = resolve("slow.example")
		close(done)
	}()
	<-started
	before := time.Now()
	ip, err := resolve("fast.example")
	if err != nil || ip.String() != "192.0.2.20" {
		t.Fatalf("fast cache hit = %v, %v", ip, err)
	}
	if elapsed := time.Since(before); elapsed > 100*time.Millisecond {
		t.Fatalf("cache hit blocked for %s", elapsed)
	}
	close(release)
	<-done
}

func TestConnectRetryInvalidatesCachedAddressAfterDialFailure(t *testing.T) {
	oldLookup := lookupIPv4
	oldDial := dialTCP
	oldPort := connectPort
	defer func() {
		lookupIPv4 = oldLookup
		dialTCP = oldDial
		connectPort = oldPort
	}()
	resolveMu.Lock()
	resolveCache = map[string]dnsCacheEntry{}
	resolveCalls = map[string]*dnsInflight{}
	resolveMu.Unlock()
	lookups := 0
	lookupIPv4 = func(context.Context, string) ([]net.IP, error) {
		lookups++
		return []net.IP{net.IPv4(192, 0, 2, byte(30+lookups))}, nil
	}
	dials := 0
	dialTCP = func(string, string, time.Duration) (net.Conn, error) {
		dials++
		if dials == 1 {
			return nil, errors.New("synthetic dial failure")
		}
		client, server := net.Pipe()
		_ = server.Close()
		return client, nil
	}
	conn, ip, err := connectWithRetry("retry.example")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if lookups != 2 || dials != 2 || ip != "192.0.2.32" {
		t.Fatalf("lookups=%d dials=%d ip=%s", lookups, dials, ip)
	}
}

func TestConnectRejectsResolvedLocalAddressWithoutDialing(t *testing.T) {
	oldLookup := lookupIPv4
	oldDial := dialTCP
	oldLocalIPs, oldLocalIPsAt := localIPs, localIPsAt
	defer func() {
		lookupIPv4 = oldLookup
		dialTCP = oldDial
		localIPs, localIPsAt = oldLocalIPs, oldLocalIPsAt
	}()
	resolveMu.Lock()
	resolveCache = map[string]dnsCacheEntry{}
	resolveCalls = map[string]*dnsInflight{}
	resolveMu.Unlock()
	self := net.IPv4(185, 240, 120, 152)
	localIPs = map[string]struct{}{self.String(): {}}
	localIPsAt = time.Now()
	lookupIPv4 = func(context.Context, string) ([]net.IP, error) {
		return []net.IP{self}, nil
	}
	dials := 0
	dialTCP = func(string, string, time.Duration) (net.Conn, error) {
		dials++
		return nil, errors.New("must not dial")
	}

	conn, _, err := connectWithRetry("self-loop.example")
	if conn != nil {
		_ = conn.Close()
		t.Fatal("self-loop returned a connection")
	}
	if err == nil || !strings.Contains(err.Error(), "self-loop") {
		t.Fatalf("error = %v, want self-loop rejection", err)
	}
	if dials != 0 {
		t.Fatalf("dials = %d, want 0", dials)
	}
}

// ownedIPv4 returns an IPv4 address this host really owns, so the kernel
// agrees it is local. The test must use a real local address: the guard's
// kernel check asks the routing table, and a made-up address would be
// somebody else's.
func ownedIPv4(t *testing.T) net.IP {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skipf("cannot enumerate local addresses: %v", err)
	}
	for _, addr := range addrs {
		var ip net.IP
		switch value := addr.(type) {
		case *net.IPNet:
			ip = value.IP
		case *net.IPAddr:
			ip = value.IP
		}
		if ip != nil && ip.To4() != nil && !ip.IsLoopback() {
			return ip
		}
	}
	t.Skip("no non-loopback IPv4 address on this host")
	return nil
}

// A snapshot taken before an address change must not survive it. This is the
// vpn2 case of 2026-11-01: the process had been running since 2026-09-16 and
// held the old public address, so the name that resolves to the host's own
// new address passed the guard and the edge dialled its own :443 forever.
func TestSelfLoopGuardSeesAnAddressItDidNotKnowAtStartup(t *testing.T) {
	oldLookup := lookupIPv4
	oldDial := dialTCP
	oldLocalIPs, oldLocalIPsAt := localIPs, localIPsAt
	defer func() {
		lookupIPv4 = oldLookup
		dialTCP = oldDial
		localIPs, localIPsAt = oldLocalIPs, oldLocalIPsAt
	}()
	resolveMu.Lock()
	resolveCache = map[string]dnsCacheEntry{}
	resolveCalls = map[string]*dnsInflight{}
	resolveMu.Unlock()

	// The snapshot knows only the address the host had at startup.
	// The address the name resolves to must be one this host really owns,
	// otherwise the kernel is right to say it is somebody else's.
	newAddress := ownedIPv4(t)
	localIPs = map[string]struct{}{"203.0.113.7": {}}
	localIPsAt = time.Now()

	lookupIPv4 = func(context.Context, string) ([]net.IP, error) {
		return []net.IP{newAddress}, nil
	}
	dials := 0
	dialTCP = func(string, string, time.Duration) (net.Conn, error) {
		dials++
		return nil, errors.New("must not dial")
	}

	conn, _, err := connectWithRetry("tg.example.com")
	if conn != nil {
		_ = conn.Close()
		t.Fatal("self-loop returned a connection")
	}
	if err == nil || !strings.Contains(err.Error(), "self-loop") {
		t.Fatalf("error = %v, want self-loop rejection", err)
	}
	if dials != 0 {
		t.Fatalf("dials = %d, want 0 (must never dial itself)", dials)
	}
}

// The kernel is the authority on which addresses this host answers for, so a
// stale snapshot must not be able to authorise a dial to one of them.
func TestKernelDecidesWhetherAnAddressIsLocal(t *testing.T) {
	oldLocalIPs, oldLocalIPsAt := localIPs, localIPsAt
	defer func() {
		localIPs, localIPsAt = oldLocalIPs, oldLocalIPsAt
	}()

	// An address this host owns must be recognised.
	localIPs = map[string]struct{}{}
	localIPsAt = time.Time{}
	if !isLocalDestination(net.ParseIP("127.0.0.1")) {
		t.Fatal("loopback must be refused")
	}

	// A routable address that is not ours must be allowed.
	probe, err := net.ResolveUDPAddr("udp", "8.8.8.8:53")
	if err != nil {
		t.Skipf("no route to a public resolver: %v", err)
	}
	conn, err := net.DialUDP("udp", nil, probe)
	if err != nil {
		t.Skipf("cannot reach a public resolver: %v", err)
	}
	local, _ := conn.LocalAddr().(*net.UDPAddr)
	conn.Close()
	if local == nil {
		t.Skip("no local address for the probe socket")
	}
	if isLocalDestination(net.ParseIP("8.8.8.8")) {
		t.Fatal("a public address must not be refused")
	}
}

// A miss must not re-read the interface list on every request: a storm of
// misses would turn the guard into the load source it exists to stop.
func TestLocalIPRefreshIsRateLimited(t *testing.T) {
	oldLocalIPs, oldLocalIPsAt := localIPs, localIPsAt
	defer func() {
		localIPs, localIPsAt = oldLocalIPs, oldLocalIPsAt
	}()

	localIPs = map[string]struct{}{"stale": {}}
	localIPsAt = time.Now()

	first := localIPSnapshot()
	if _, ok := first["stale"]; !ok {
		t.Fatal("a fresh snapshot must be returned while it is within the interval")
	}

	localIPsMu.Lock()
	localIPs = map[string]struct{}{"stale": {}}
	localIPsMu.Unlock()

	second := localIPSnapshot()
	if _, ok := second["stale"]; !ok {
		t.Fatal("the snapshot must not be re-read within the refresh interval")
	}
}

func FuzzParseSNINeverPanics(f *testing.F) {
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x00})
	f.Add([]byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00})
	f.Add([]byte("not tls"))
	f.Fuzz(func(t *testing.T, record []byte) {
		_ = parseSNI(record)
	})
}
