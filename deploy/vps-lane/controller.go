package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

var sourceRevision = "unknown"
var laneIdentifier = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

const ipcLimit = 256 * 1024

type Target struct {
	Name, IP string
	Tags     []string
	Ports    []int
}

type observation struct {
	OK          *bool `json:"ok"`
	CheckedAtMS int64 `json:"checked_at_ms"`
}
type candidate struct {
	ID          string      `json:"id"`
	Observation observation `json:"observation"`
}
type planRequest struct {
	Family            string          `json:"family"`
	SchemaVersion     int             `json:"schema_version"`
	NowMS             int64           `json:"now_ms"`
	Context           string          `json:"context"`
	Current           *string         `json:"current"`
	CurrentIsOverride bool            `json:"current_is_override"`
	Candidates        []candidate     `json:"candidates"`
	State             json.RawMessage `json:"state"`
}
type lanePlan struct {
	Family        string          `json:"family"`
	SchemaVersion int             `json:"schema_version"`
	Action        string          `json:"action"`
	Target        *string         `json:"target"`
	Reason        string          `json:"reason"`
	State         json.RawMessage `json:"state"`
}
type selectorSnapshot struct {
	Override string
	Strategy string
}

func (s selectorSnapshot) current() *string {
	value := s.Override
	if value == "" {
		value = s.Strategy
	}
	if value == "" {
		return nil
	}
	return &value
}

const legacyInstallerSourceRevision = "legacy-install"

// The matched release never falls back to the legacy parser on readback errors.
// Only the legacy installer explicitly stamps the compatibility identifier.
func readBalancerInfo(revision, planner string, raw []byte) (selectorSnapshot, error) {
	if revision == legacyInstallerSourceRevision {
		return parseLegacyBalancerInfo(raw)
	}
	return parseBalancerInfo(planner, raw)
}

// Only the old installer, which does not ship a planner, uses this parser.
func parseLegacyBalancerInfo(raw []byte) (selectorSnapshot, error) {
	var result selectorSnapshot
	section := -1
	seen, rows := [2]bool{}, [2]bool{}
	values := [2]string{}
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "-") {
			switch strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, "-")), ":") {
			case "Selecting Override":
				section = 0
			case "Selects":
				section = 1
			default:
				return result, errors.New("unknown Xray readback section")
			}
			if seen[section] {
				return result, errors.New("duplicate Xray readback section")
			}
			seen[section] = true
			continue
		}
		fields := strings.Fields(line)
		if section < 0 || rows[section] || len(fields) < 1 || len(fields) > 2 || fields[0] != "1" {
			return result, errors.New("invalid Xray readback row")
		}
		rows[section] = true
		if len(fields) == 2 {
			if !laneIdentifier.MatchString(fields[1]) {
				return result, errors.New("invalid Xray readback target")
			}
			values[section] = fields[1]
		}
	}
	if seen != [2]bool{true, true} || rows != [2]bool{true, true} {
		return result, errors.New("incomplete Xray readback")
	}
	return selectorSnapshot{Override: values[0], Strategy: values[1]}, nil
}

// The shared Rust parser owns the text-to-observation boundary. A missing
// parser or invalid reply is a readback failure, never an empty selector.
func parseBalancerInfo(planner string, raw []byte) (selectorSnapshot, error) {
	if len(raw) > ipcLimit {
		return selectorSnapshot{}, errors.New("Xray readback exceeds limit")
	}
	output, err := child(planner, []string{"xray-readback", "--json"}, raw)
	if err != nil {
		return selectorSnapshot{}, err
	}
	var reply struct {
		Override *string `json:"override"`
		Strategy *string `json:"strategy"`
	}
	if err = decodeJSON(output, &reply); err != nil || reply.Override == nil || reply.Strategy == nil {
		return selectorSnapshot{}, errors.New("invalid Xray readback response")
	}
	return selectorSnapshot{Override: *reply.Override, Strategy: *reply.Strategy}, nil
}

type boundedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(value []byte) (int, error) {
	if len(value) > b.limit-b.Len() {
		return 0, errors.New("child output exceeds limit")
	}
	return b.Buffer.Write(value)
}

func child(command string, arguments []string, input []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, command, arguments...)
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Stdin = bytes.NewReader(input)
	stdout := &boundedBuffer{limit: ipcLimit}
	stderr := &boundedBuffer{limit: 4096}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		// Child output can include private network details; report only the boundary error.
		return nil, fmt.Errorf("%s command failed: %w", filepath.Base(command), err)
	}
	return stdout.Bytes(), nil
}

func decodeJSON(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}

func runPlanner(binary string, request planRequest) (lanePlan, error) {
	var result lanePlan
	input, err := json.Marshal(request)
	if err != nil || len(input) > ipcLimit {
		return result, errors.New("planner input is invalid or too large")
	}
	output, err := child(binary, []string{"infrastructure-plan", "--json"}, input)
	if err != nil {
		return result, err
	}
	if err = decodeJSON(output, &result); err != nil {
		return result, fmt.Errorf("invalid planner JSON: %w", err)
	}
	if result.Family != "ordered_lane" || result.SchemaVersion != 1 || len(result.Reason) > 256 || len(result.State) == 0 || result.State[0] != '{' {
		return result, errors.New("invalid planner response contract")
	}
	if result.Action == "hold" && result.Target == nil {
		return result, nil
	}
	if result.Action == "select" && result.Target != nil {
		for _, lane := range request.Candidates {
			if lane.ID == *result.Target {
				return result, nil
			}
		}
	}
	return result, errors.New("invalid planner effect")
}

// A single descriptor boundary avoids lstat/open races and never blocks on a FIFO.
// A nil directory means Linux AT_FDCWD; state always uses a pinned directory FD.
func openRegular(directory *os.File, name string, flags int, mode uint32, private bool) (*os.File, error) {
	baseFD := -100 // AT_FDCWD on the supported Linux hosts.
	if directory != nil {
		baseFD = int(directory.Fd())
	}
	fd, err := syscall.Openat(baseFD, name, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, mode)
	if err != nil {
		return nil, err
	}
	var info syscall.Stat_t
	if err = syscall.Fstat(fd, &info); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if info.Mode&syscall.S_IFMT != syscall.S_IFREG || (private && (info.Nlink != 1 || info.Uid != uint32(os.Geteuid()) || info.Mode&0077 != 0)) {
		syscall.Close(fd)
		return nil, errors.New("unsafe nonregular or shared file")
	}
	return os.NewFile(uintptr(fd), name), nil
}

type stateStore struct{ directory *os.File }

func openStateStore(path string) (*stateStore, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("state directory must be absolute")
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var info syscall.Stat_t
	if err = syscall.Fstat(fd, &info); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if info.Mode&syscall.S_IFMT != syscall.S_IFDIR || info.Uid != uint32(os.Geteuid()) || info.Mode&0077 != 0 || info.Mode&0700 != 0700 {
		syscall.Close(fd)
		return nil, errors.New("state directory must be privately owned with mode 0700")
	}
	return &stateStore{directory: os.NewFile(uintptr(fd), path)}, nil
}

func (s *stateStore) load(name string) (json.RawMessage, error) {
	file, err := openRegular(s.directory, name, syscall.O_RDONLY, 0, true)
	if errors.Is(err, syscall.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, ipcLimit+1))
	if err != nil || len(data) > ipcLimit || !json.Valid(data) {
		return nil, errors.New("planner state is invalid or too large")
	}
	return data, nil
}

func (s *stateStore) checkExisting(name string) error {
	file, err := openRegular(s.directory, name, syscall.O_RDONLY, 0, true)
	if errors.Is(err, syscall.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	return file.Close()
}

func (s *stateStore) save(name string, state json.RawMessage) error {
	if err := s.checkExisting(name); err != nil {
		return err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return err
	}
	temporary := ".ordered-lane-" + hex.EncodeToString(random[:])
	file, err := openRegular(s.directory, temporary, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY, 0600, true)
	if err != nil {
		return err
	}
	defer syscall.Unlinkat(int(s.directory.Fd()), temporary)
	if _, err = file.Write(state); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = s.checkExisting(name); err != nil {
		return err
	}
	if err = syscall.Renameat(int(s.directory.Fd()), temporary, int(s.directory.Fd()), name); err != nil {
		return err
	}
	return s.directory.Sync()
}

func loadState(path string) (json.RawMessage, error) {
	store, err := openStateStore(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer store.directory.Close()
	return store.load(filepath.Base(path))
}
func saveState(path string, state json.RawMessage) error {
	store, err := openStateStore(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer store.directory.Close()
	return store.save(filepath.Base(path), state)
}

// An SSH greeting proves the target answered through the candidate path.
// A missing local listener is unknown; protocol failure is a negative observation.
func probe(ip string, port int) observation {
	result := observation{}
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)), time.Second)
	if err != nil {
		result.CheckedAtMS = time.Now().UnixMilli()
		return result
	}
	defer c.Close()
	ok := false
	result.OK = &ok
	c.SetDeadline(time.Now().Add(5 * time.Second))
	destination := net.JoinHostPort(ip, "22")
	if _, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", destination, destination); err == nil {
		r := bufio.NewReader(io.LimitReader(c, 16*1024))
		line, readErr := r.ReadString('\n')
		if readErr == nil && strings.Contains(line, " 200 ") {
			for {
				line, readErr = r.ReadString('\n')
				if readErr != nil || line == "\r\n" {
					break
				}
			}
			if readErr == nil {
				// Some HTTP outbounds open the next hop only after client payload.
				_, err = fmt.Fprint(c, "SSH-2.0-lane_probe\r\n")
				if err == nil {
					line, readErr = r.ReadString('\n')
					ok = readErr == nil && strings.HasPrefix(line, "SSH-")
				}
			}
		}
	}
	result.CheckedAtMS = time.Now().UnixMilli()
	return result
}

type cycleIO struct {
	readSelector func() (selectorSnapshot, error)
	measure      func() []candidate
	plan         func(planRequest) (lanePlan, error)
	load         func() (json.RawMessage, error)
	save         func(json.RawMessage) error
	guard        func() error
	selectTarget func(string) error
	now          func() int64
	receipt      func(selectorSnapshot, string) error
}

func cycle(target Target, contextID string, io cycleIO) (string, error) {
	if err := io.guard(); err != nil {
		return "", err
	}
	before, err := io.readSelector()
	if err != nil {
		return "", err
	}
	state, err := io.load()
	if err != nil {
		return "", err
	}
	observations := io.measure()
	request := planRequest{Family: "ordered_lane", SchemaVersion: 1, NowMS: io.now(), Context: contextID,
		Current: before.current(), CurrentIsOverride: before.Override != "", Candidates: observations, State: state}
	plan, err := io.plan(request)
	if err != nil {
		return "", err
	}
	if err = io.save(plan.State); err != nil {
		return "", err
	}
	if plan.Action == "hold" {
		after, readErr := io.readSelector()
		if readErr != nil || after != before {
			return "", errors.New("Xray selector changed before hold readback")
		}
		if err = io.guard(); err != nil {
			return "", err
		}
		if io.receipt != nil {
			err = io.receipt(after, plan.Reason)
		}
		return plan.Reason, err
	}
	if plan.Action != "select" || plan.Target == nil {
		return "", errors.New("invalid planner intent")
	}
	if err = io.guard(); err != nil {
		return "", err
	}
	current, err := io.readSelector()
	if err != nil || current != before {
		return "", errors.New("Xray selector changed during observation")
	}
	if err = io.selectTarget(*plan.Target); err != nil {
		return "", err
	}
	after, err := io.readSelector()
	if err != nil || after.Override != *plan.Target {
		return "", errors.New("Xray override did not confirm the planned target")
	}
	if err = io.guard(); err != nil {
		return "", err
	}
	if io.receipt != nil {
		err = io.receipt(after, plan.Reason)
	}
	return plan.Reason, err
}

func targetContext(target Target, configHash string) string {
	data, _ := json.Marshal(target)
	hash := sha256.Sum256(append(data, []byte(configHash)...))
	return "vps-lane:" + hex.EncodeToString(hash[:])
}

func hashFile(path string) (string, error) {
	file, err := openRegular(nil, path, syscall.O_RDONLY, 0, false)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, 1024*1024+1))
	if err != nil || n > 1024*1024 {
		return "", errors.New("topology file is unreadable or too large")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func watch(t Target, planner string, store *stateStore, contextID string, guard func() error) {
	readSelector := func() (selectorSnapshot, error) {
		output, err := child("xray", []string{"api", "bi", "--server=127.0.0.1:19841", "--timeout=2", t.Name}, nil)
		if err != nil {
			return selectorSnapshot{}, err
		}
		return readBalancerInfo(sourceRevision, planner, output)
	}
	measure := func() []candidate {
		result := make([]candidate, len(t.Tags))
		var pending sync.WaitGroup
		for i, port := range t.Ports {
			pending.Add(1)
			go func(i, port int) {
				defer pending.Done()
				result[i] = candidate{ID: t.Tags[i], Observation: probe(t.IP, port)}
			}(i, port)
		}
		pending.Wait()
		return result
	}
	stateName := t.Name + ".json"
	io := cycleIO{readSelector: readSelector, measure: measure, guard: guard, now: func() int64 { return time.Now().UnixMilli() },
		load: func() (json.RawMessage, error) { return store.load(stateName) }, save: func(state json.RawMessage) error { return store.save(stateName, state) },
		plan: func(request planRequest) (lanePlan, error) { return runPlanner(planner, request) },
		receipt: func(snapshot selectorSnapshot, reason string) error {
			data, err := json.Marshal(map[string]any{
				"schema_version": 1, "engine": "bez-vps-lane-adapter", "source_revision": sourceRevision,
				"release_id": os.Getenv("BEZ_RELEASE_ID"), "target": t.Name, "context": contextID,
				"checked_at_ms": time.Now().UnixMilli(), "observed_current": snapshot.current(),
				"current_is_override": snapshot.Override != "", "planner_family": "ordered_lane", "reason": reason,
			})
			if err != nil {
				return err
			}
			return store.save(t.Name+".status.json", data)
		},
		selectTarget: func(tag string) error {
			_, err := child("xray", []string{"api", "bo", "--server=127.0.0.1:19841", "--timeout=2", "-b", t.Name, tag}, nil)
			return err
		}}
	for {
		reason, err := cycle(t, contextID, io)
		if err != nil {
			log.Printf("%s held: %v", t.Name, err)
		} else {
			log.Printf("%s plan=%s", t.Name, reason)
		}
		time.Sleep(10 * time.Second)
	}
}

func validateTargets(targets []Target) error {
	if len(targets) == 0 || len(targets) > 32 {
		return errors.New("invalid target count")
	}
	seen, total := map[string]bool{}, 0
	statePaths := map[string]bool{}
	for _, target := range targets {
		if !laneIdentifier.MatchString(target.Name) || seen[target.Name] || net.ParseIP(target.IP) == nil || len(target.Tags) == 0 || len(target.Tags) > 32 || len(target.Ports) != len(target.Tags) {
			return errors.New("invalid lane target")
		}
		seen[target.Name] = true
		for _, suffix := range []string{".json", ".status.json"} {
			path := target.Name + suffix
			if statePaths[path] {
				return errors.New("lane state filenames overlap")
			}
			statePaths[path] = true
		}
		tags := map[string]bool{}
		for i, tag := range target.Tags {
			if !laneIdentifier.MatchString(tag) || tags[tag] || target.Ports[i] < 1 || target.Ports[i] > 65535 {
				return errors.New("invalid lane candidate")
			}
			tags[tag] = true
		}
		total += len(target.Tags)
	}
	if total > 128 {
		return errors.New("lane probe count exceeds bound")
	}
	return nil
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "engine-version" && os.Args[2] == "--json" {
		json.NewEncoder(os.Stdout).Encode(map[string]any{"schema_version": 1, "engine": "bez-vps-lane-adapter", "source_revision": sourceRevision, "families": []string{"ordered_lane"}})
		return
	}
	if len(os.Args) != 1 {
		log.Fatal("expected no arguments or engine-version --json")
	}
	var targets []Target
	targetFile, err := openRegular(nil, "/lane/targets.json", syscall.O_RDONLY, 0, false)
	if err != nil {
		log.Fatal("lane target file is unreadable")
	}
	b, err := io.ReadAll(io.LimitReader(targetFile, ipcLimit+1))
	targetFile.Close()
	if err != nil || len(b) > ipcLimit {
		log.Fatal("lane target file is unreadable or too large")
	}
	if err = decodeJSON(b, &targets); err != nil {
		log.Fatal(err)
	}
	if err = validateTargets(targets); err != nil {
		log.Fatal(err)
	}
	configHash, err := hashFile("/lane/config.json")
	if err != nil {
		log.Fatal(err)
	}
	// Bind the parsed target list to these exact bytes, not a second pathname read.
	targetDigest := sha256.Sum256(b)
	targetsHash := hex.EncodeToString(targetDigest[:])
	guard := func() error {
		for path, expected := range map[string]string{"/lane/config.json": configHash, "/lane/targets.json": targetsHash} {
			actual, err := hashFile(path)
			if err != nil || actual != expected {
				return errors.New("lane topology changed; preserving current selector")
			}
		}
		return nil
	}
	stateDir := os.Getenv("BEZ_PLAN_STATE_DIR")
	if stateDir == "" {
		stateDir = "/state"
	}
	store, err := openStateStore(stateDir)
	if err != nil {
		log.Fatal(err)
	}
	defer store.directory.Close()
	lock, err := openRegular(store.directory, "controller.lock", syscall.O_CREAT|syscall.O_RDWR, 0600, true)
	if err != nil {
		log.Fatal(err)
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		log.Fatal("another ordered lane controller owns this state")
	}
	planner := os.Getenv("BEZ_PLAN_BIN")
	if planner == "" {
		planner = "/lane/bez-plan"
	}
	if os.Getenv("HAOS_TAIL") == "1" {
		go func() { log.Fatal(http.ListenAndServe("127.0.0.1:19842", http.HandlerFunc(serveTail))) }()
	}
	for _, t := range targets {
		go watch(t, planner, store, targetContext(t, configHash), guard)
	}
	select {}
}
