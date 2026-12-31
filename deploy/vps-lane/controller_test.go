package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var plannerOnce sync.Once
var testPlanner string
var plannerError error

func plannerBinary(t *testing.T) string {
	t.Helper()
	plannerOnce.Do(func() {
		testPlanner = os.Getenv("BEZ_PLAN_TEST_BIN")
		if testPlanner != "" {
			if _, plannerError = os.Stat(testPlanner); plannerError == nil {
				return
			}
			return
		}
		_, file, _, _ := runtime.Caller(0)
		root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "rust", "bez-autoheal"))
		command := exec.Command("cargo", "+1.82.0", "build", "--locked", "-p", "bez-plan")
		command.Dir = root
		command.Env = append(os.Environ(), "CARGO_BUILD_JOBS=2")
		if out, err := command.CombinedOutput(); err != nil {
			plannerError = fmt.Errorf("real shared planner build failed: %w: %s", err, out)
			return
		}
		testPlanner = filepath.Join(root, "target", "debug", "bez-plan")
		if target := os.Getenv("CARGO_TARGET_DIR"); target != "" {
			if !filepath.IsAbs(target) {
				target = filepath.Join(root, target)
			}
			testPlanner = filepath.Join(target, "debug", "bez-plan")
		}
	})
	if plannerError != nil {
		t.Fatal(plannerError)
	}
	return testPlanner
}

func verdict(value bool) *bool { return &value }
func observed(id string, ok *bool, at int64) candidate {
	return candidate{ID: id, Observation: observation{OK: ok, CheckedAtMS: at}}
}
func request(current string, a, b *bool, at int64) planRequest {
	return planRequest{Family: "ordered_lane", SchemaVersion: 1, Context: "lane:fixture", NowMS: at,
		Current: &current, CurrentIsOverride: true,
		Candidates: []candidate{observed("direct", a, at), observed("relay", b, at)}}
}

func TestActualCorePreservesUnknownStaleAllFailedAndOrdering(t *testing.T) {
	binary := plannerBinary(t)
	unknown, err := runPlanner(binary, request("direct", nil, verdict(true), 1_000))
	if err != nil || unknown.Action != "hold" {
		t.Fatalf("unknown active: %+v %v", unknown, err)
	}
	stale := request("relay", verdict(true), verdict(true), 100_000)
	stale.Candidates[0].Observation.CheckedAtMS = 1_000
	plan, err := runPlanner(binary, stale)
	if err != nil || plan.Action != "hold" {
		t.Fatalf("stale priority: %+v %v", plan, err)
	}
	failed := request("direct", verdict(false), verdict(false), 1_000)
	plan, err = runPlanner(binary, failed)
	if err != nil {
		t.Fatal(err)
	}
	failed = request("direct", verdict(false), verdict(false), 11_000)
	failed.State = plan.State
	plan, err = runPlanner(binary, failed)
	if err != nil || plan.Action != "hold" {
		t.Fatalf("all failed: %+v %v", plan, err)
	}
	plan, err = runPlanner(binary, request("relay", verdict(true), verdict(true), 1_000))
	if err != nil || plan.Target == nil || *plan.Target != "direct" {
		t.Fatalf("declared priority: %+v %v", plan, err)
	}
}

type fixture struct {
	io       cycleIO
	state    json.RawMessage
	selected string
	writes   int
	at       int64
	probeA   *bool
	probeB   *bool
	failRead bool
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{selected: "direct", at: 1_000, probeA: verdict(false), probeB: verdict(true)}
	binary := plannerBinary(t)
	f.io = cycleIO{
		guard: func() error { return nil }, now: func() int64 { return f.at },
		readSelector: func() (selectorSnapshot, error) {
			if f.failRead {
				return selectorSnapshot{}, errors.New("readback unavailable")
			}
			return selectorSnapshot{Override: f.selected, Strategy: "direct"}, nil
		},
		measure: func() []candidate {
			return []candidate{observed("direct", f.probeA, f.at), observed("relay", f.probeB, f.at)}
		},
		load: func() (json.RawMessage, error) { return f.state, nil },
		save: func(state json.RawMessage) error { f.state = append(json.RawMessage{}, state...); return nil },
		plan: func(request planRequest) (lanePlan, error) { return runPlanner(binary, request) },
		selectTarget: func(tag string) error {
			var state map[string]any
			if err := json.Unmarshal(f.state, &state); err != nil || state["last_selection"] == nil {
				return errors.New("effect attempted without reserved state")
			}
			f.writes++
			f.selected = tag
			return nil
		},
	}
	return f
}
func tick(f *fixture) (string, error) { return cycle(Target{}, "lane:fixture", f.io) }

func TestActualCoreTwoFailuresReservationAndReadback(t *testing.T) {
	f := newFixture(t)
	if _, err := tick(f); err != nil || f.writes != 0 {
		t.Fatalf("first failure: writes=%d %v", f.writes, err)
	}
	if _, err := tick(f); err != nil || f.writes != 0 {
		t.Fatalf("replayed failure: writes=%d %v", f.writes, err)
	}
	f.at = 11_000
	if _, err := tick(f); err != nil || f.writes != 1 || f.selected != "relay" {
		t.Fatalf("confirmed failure: writes=%d selected=%s %v", f.writes, f.selected, err)
	}
	var state map[string]any
	json.Unmarshal(f.state, &state)
	if state["observed_current"] != "direct" {
		t.Fatal("planned target was speculatively stored as observed selection")
	}
	f.at = 21_000
	if _, err := tick(f); err != nil || f.writes != 1 {
		t.Fatalf("verified stable selection: writes=%d %v", f.writes, err)
	}
}

func TestActualCoreEffectFailureDoesNotInventSuccessOrReplayEffect(t *testing.T) {
	f := newFixture(t)
	tick(f)
	f.at = 11_000
	f.io.selectTarget = func(string) error { f.writes++; return errors.New("Xray refused") }
	if _, err := tick(f); err == nil || f.selected != "direct" || f.writes != 1 {
		t.Fatal("failed effect was accepted")
	}
	if _, err := tick(f); err != nil || f.writes != 1 {
		t.Fatal("reserved identical evidence was replayed")
	}
}

func TestActualCoreEngineAndStateFailurePreserveCurrentSelector(t *testing.T) {
	for _, failure := range []string{"missing", "invalid", "state"} {
		t.Run(failure, func(t *testing.T) {
			f := newFixture(t)
			f.selected = "relay"
			f.probeA = verdict(true)
			switch failure {
			case "missing":
				f.io.plan = func(request planRequest) (lanePlan, error) { return runPlanner("/missing/bez-plan", request) }
			case "invalid":
				path := filepath.Join(t.TempDir(), "invalid-plan")
				os.WriteFile(path, []byte("#!/bin/sh\nprintf '%s' '{\"family\":\"ordered_lane\",\"schema_version\":1,\"action\":\"restart\",\"target\":null,\"reason\":\"bad\",\"state\":{}}'\n"), 0700)
				f.io.plan = func(request planRequest) (lanePlan, error) { return runPlanner(path, request) }
			case "state":
				f.io.save = func(json.RawMessage) error { return errors.New("disk unavailable") }
			}
			if _, err := tick(f); err == nil || f.writes != 0 || f.selected != "relay" {
				t.Fatalf("unsafe failure behavior: writes=%d %v", f.writes, err)
			}
		})
	}
}

func TestActualCoreSelectorCASAndPostEffectReadback(t *testing.T) {
	for _, failure := range []string{"changed", "readback"} {
		t.Run(failure, func(t *testing.T) {
			f := newFixture(t)
			f.selected, f.probeA = "relay", verdict(true)
			if failure == "changed" {
				reads := 0
				f.io.readSelector = func() (selectorSnapshot, error) {
					reads++
					if reads > 1 {
						return selectorSnapshot{Override: "foreign", Strategy: "direct"}, nil
					}
					return selectorSnapshot{Override: "relay", Strategy: "direct"}, nil
				}
			} else {
				f.io.selectTarget = func(string) error { f.writes++; return nil }
			}
			if _, err := tick(f); err == nil || (failure == "changed" && f.writes != 0) {
				t.Fatalf("unsafe selector acceptance: writes=%d %v", f.writes, err)
			}
		})
	}
}

func TestStrictXrayReadback(t *testing.T) {
	binary := plannerBinary(t)
	good := "- Selecting Override:\n  1 relay\n- Selects:\n  1 direct\n"
	got, err := readBalancerInfo("fixture-current", binary, []byte(good))
	if err != nil || got.Override != "relay" || *got.current() != "relay" {
		t.Fatalf("%+v %v", got, err)
	}
	empty, err := readBalancerInfo("fixture-current", binary, []byte("- Selecting Override:\n1\n- Selects:\n1 direct\n"))
	if err != nil || empty.Override != "" || *empty.current() != "direct" {
		t.Fatalf("%+v %v", empty, err)
	}
	for _, text := range []string{"", good + "noise", good + "- Selects:\n1 other\n", "- Selecting Override:\n1 relay\n", strings.Replace(good, "1 relay", "1 relay extra", 1)} {
		if _, err = readBalancerInfo("fixture-current", binary, []byte(text)); err == nil {
			t.Fatalf("accepted malformed readback: %q", text)
		}
	}
}

func TestReadbackLegacyModeIsExplicitAndManagedModeFailsClosed(t *testing.T) {
	good := []byte("- Selecting Override:\n1 direct\n- Selects:\n1 relay\n")
	missing := filepath.Join(t.TempDir(), "missing-planner")
	got, err := readBalancerInfo(legacyInstallerSourceRevision, missing, good)
	if err != nil || got != (selectorSnapshot{Override: "direct", Strategy: "relay"}) {
		t.Fatalf("legacy installer lost readback parity: %+v %v", got, err)
	}
	if _, err := readBalancerInfo(legacyInstallerSourceRevision, missing, []byte("malformed")); err == nil {
		t.Fatal("legacy mode accepted malformed readback")
	}
	cases := []struct {
		name, planner string
		input         []byte
	}{
		{name: "missing planner must not use legacy parser", planner: missing, input: good},
		{name: "actual parser rejects malformed readback", planner: plannerBinary(t), input: []byte("malformed")},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			f := newFixture(t)
			f.io.readSelector = func() (selectorSnapshot, error) {
				return readBalancerInfo("fixture-current", test.planner, test.input)
			}
			f.io.load = func() (json.RawMessage, error) {
				t.Fatal("state was loaded after readback failure")
				return nil, nil
			}
			f.io.save = func(json.RawMessage) error {
				t.Fatal("state was written after readback failure")
				return nil
			}
			if _, err := tick(f); err == nil || f.writes != 0 {
				t.Fatalf("unsafe readback failure: effects=%d %v", f.writes, err)
			}
		})
	}
}

func TestOpaqueStateRejectsSpecialFilesAndPersistsExactJSON(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "lane.json")
	data := json.RawMessage(`{"reserved":true}`)
	if err := saveState(path, data); err != nil {
		t.Fatal(err)
	}
	got, err := loadState(path)
	if err != nil || string(got) != string(data) {
		t.Fatalf("%s %v", got, err)
	}
	for _, kind := range []string{"symlink", "fifo", "directory"} {
		bad := filepath.Join(dir, kind)
		switch kind {
		case "symlink":
			os.Symlink(path, bad)
		case "fifo":
			syscall.Mkfifo(bad, 0600)
		case "directory":
			os.Mkdir(bad, 0700)
		}
		if _, err = loadState(bad); err == nil {
			t.Fatalf("accepted %s read", kind)
		}
		if err = saveState(bad, data); err == nil {
			t.Fatalf("accepted %s write", kind)
		}
	}
}

func TestSSHProbeDistinguishesReadinessAndMissingLocalListener(t *testing.T) {
	for _, success := range []bool{false, true} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer listener.Close()
			c, err := listener.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			r := bufio.NewReader(c)
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if line == "\r\n" {
					break
				}
			}
			if !success {
				fmt.Fprint(c, "HTTP/1.1 503 unavailable\r\n\r\n")
				return
			}
			fmt.Fprint(c, "HTTP/1.1 200 connected\r\n\r\n")
			r.ReadString('\n')
			fmt.Fprint(c, "SSH-2.0-fixture\r\n")
		}()
		got := probe("192.0.2.1", port)
		<-done
		if got.OK == nil || *got.OK != success || got.CheckedAtMS <= 0 {
			t.Fatalf("probe=%+v", got)
		}
		got = probe("192.0.2.1", port)
		if got.OK != nil {
			t.Fatal("missing local listener became definitive failure")
		}
	}
}

func TestAcceptanceReceiptRequiresRealPlanAndFreshReadback(t *testing.T) {
	f := newFixture(t)
	receipts := 0
	f.io.receipt = func(snapshot selectorSnapshot, reason string) error {
		if snapshot.Override != f.selected || reason == "" {
			return errors.New("invalid observed receipt")
		}
		receipts++
		return nil
	}
	if _, err := tick(f); err != nil || receipts != 1 {
		t.Fatalf("hold receipt count=%d err=%v", receipts, err)
	}
	f.at = 11_000
	f.io.selectTarget = func(string) error { f.writes++; return nil }
	if _, err := tick(f); err == nil || receipts != 1 {
		t.Fatalf("unconfirmed effect made receipt: %d %v", receipts, err)
	}
	f.io.plan = func(planRequest) (lanePlan, error) { return lanePlan{}, errors.New("engine unavailable") }
	if _, err := tick(f); err == nil || receipts != 1 {
		t.Fatalf("failed IPC made receipt: %d %v", receipts, err)
	}
}

func TestTargetValidationPreventsStateFilenameCollisions(t *testing.T) {
	a := Target{Name: "lane", IP: "192.0.2.1", Tags: []string{"direct"}, Ports: []int{19850}}
	b := a
	b.Name = "lane.status"
	if validateTargets([]Target{a, b}) == nil {
		t.Fatal("overlapping state and status files accepted")
	}
}

func TestDescriptorBoundaryRejectsFIFOAndLinksWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	if err := os.WriteFile(regular, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "symbolic")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, fifo, dir} {
		if f, err := openRegular(nil, path, syscall.O_RDONLY, 0, false); err == nil {
			f.Close()
			t.Fatalf("accepted unsafe path %s", path)
		}
		if _, err := hashFile(path); err == nil {
			t.Fatalf("hashed unsafe path %s", path)
		}
	}
	hard := filepath.Join(dir, "hard")
	if err := os.Link(regular, hard); err != nil {
		t.Fatal(err)
	}
	if f, err := openRegular(nil, hard, syscall.O_RDONLY, 0, true); err == nil {
		f.Close()
		t.Fatal("accepted shared state inode")
	}
	if f, err := openRegular(nil, link, syscall.O_CREAT|syscall.O_RDWR, 0600, true); err == nil {
		f.Close()
		t.Fatal("followed lock symlink")
	}
}

func TestPrivateStateDirectoryAndPinnedDescriptor(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "state")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	// Mkdir applies the caller's umask; set the nonprivate fixture explicitly.
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if store, err := openStateStore(dir); err == nil {
		store.directory.Close()
		t.Fatal("accepted nonprivate state directory")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := openStateStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.directory.Close()
	original := filepath.Join(root, "original")
	if err = os.Rename(dir, original); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err = store.save("lane.json", json.RawMessage(`{"reserved":true}`)); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(dir, "lane.json")); !os.IsNotExist(err) {
		t.Fatal("state write followed replaced directory path")
	}
	if _, err = os.Stat(filepath.Join(original, "lane.json")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err = os.Symlink(original, link); err != nil {
		t.Fatal(err)
	}
	if other, err := openStateStore(link); err == nil {
		other.directory.Close()
		t.Fatal("followed state directory symlink")
	}
}

func TestMetadataAdmissionDoesNotInitializePrivateTailConfiguration(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "controller")
	build := exec.Command("go", "build", "-trimpath", "-o", binary, "controller.go", "tail.go")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+runtime.GOOS, "GOARCH="+runtime.GOARCH)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("actual adapter build failed: %v %s", err, output)
	}
	fifo := filepath.Join(t.TempDir(), "private-config")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, "engine-version", "--json")
	command.Env = append(os.Environ(), "HAOS_TAIL=1", "VPN_LANE_TAIL_CONFIG="+fifo)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("metadata initialized private config: %v %s", err, output)
	}
	var metadata struct {
		SchemaVersion  int      `json:"schema_version"`
		Engine         string   `json:"engine"`
		SourceRevision string   `json:"source_revision"`
		Families       []string `json:"families"`
	}
	if err = decodeJSON(output, &metadata); err != nil || metadata.Engine != "bez-vps-lane-adapter" || metadata.SchemaVersion != 1 || metadata.SourceRevision != "unknown" {
		t.Fatalf("invalid unstamped metadata: %+v %v", metadata, err)
	}
}
