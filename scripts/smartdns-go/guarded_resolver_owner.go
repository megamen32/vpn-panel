//go:build darwin || linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Prototype owns a direct Go child in a protected disposable lease directory.
// It is not a package admission authority or a new main/CLI entrypoint.
type guardedResolverAdmission struct {
	generation                           [32]byte
	executable, configuration, directory string
	executableHash, configurationHash    [32]byte
}

type guardedUndoReadback struct {
	generation [32]byte
	restored   bool
}

// Neither PID nor a file replay grants authority to stop a child. Only the
// issuing process keeps its actual handle; after it dies this prototype refuses
// process cleanup. A durable independent supervisor must own the handle.
type guardedResolver struct {
	mu         sync.Mutex
	cmd        *exec.Cmd
	generation [32]byte
}

func verifyGuardedResolverFile(path string, digest [32]byte, limit int64, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != mode || info.Size() < 1 || info.Size() > limit {
		return errors.New("guarded resolver artifact metadata rejected")
	}
	meta, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(meta.Uid) != os.Geteuid() || meta.Nlink != 1 {
		return errors.New("guarded resolver artifact is not owned")
	}
	file, err := os.Open(path)
	if err != nil {
		return errors.New("guarded resolver artifact unavailable")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return errors.New("guarded resolver artifact replaced")
	}
	hash := sha256.New()
	count, err := io.Copy(hash, io.LimitReader(file, limit+1))
	var actual [32]byte
	copy(actual[:], hash.Sum(nil))
	current, latest := os.Lstat(path)
	if err != nil || latest != nil || count != info.Size() || actual != digest || !os.SameFile(info, current) {
		return errors.New("guarded resolver artifact identity mismatch")
	}
	return nil
}

func launchGuardedResolver(ctx context.Context, a guardedResolverAdmission) (*guardedResolver, error) {
	if a.generation == ([32]byte{}) || !filepath.IsAbs(a.directory) ||
		filepath.Clean(a.directory) != a.directory ||
		a.executable != filepath.Join(a.directory, "bez-smart-dns-go") ||
		a.configuration != filepath.Join(a.directory, "config.json") {
		return nil, errors.New("invalid guarded resolver lease path")
	}
	dir, err := os.Lstat(a.directory)
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 {
		return nil, errors.New("guarded resolver lease directory is not protected")
	}
	meta, ok := dir.Sys().(*syscall.Stat_t)
	if !ok || int(meta.Uid) != os.Geteuid() {
		return nil, errors.New("guarded resolver lease directory is not owned")
	}
	verify := func() error {
		if err := verifyGuardedResolverFile(a.executable, a.executableHash, 64<<20, 0755); err != nil {
			return err
		}
		return verifyGuardedResolverFile(a.configuration, a.configurationHash, 4<<20, 0600)
	}
	if err := verify(); err != nil {
		return nil, err
	}
	env := []string{"SMART_DNS_CONFIG=" + a.configuration, "SMARTDNS_STATE_DIR=" + filepath.Join(a.directory, "state"), "SMARTDNS_CACHE_FILE=" + filepath.Join(a.directory, "cache")}
	preflightCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	preflight := exec.CommandContext(preflightCtx, a.executable, "--check-config")
	preflight.Env = env
	if err := preflight.Run(); err != nil {
		return nil, errors.New("guarded resolver rejected offline preflight")
	}
	if err := verify(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path := filepath.Join(a.directory, "resolver-owner")
	record, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, errors.New("guarded resolver lease already exists or could not be reserved")
	}
	defer record.Close()
	encoder := json.NewEncoder(record)
	if err := encoder.Encode(map[string]string{"schema": "bez.guarded-resolver-owner.v1", "state": "prelaunch",
		"generation": hex.EncodeToString(a.generation[:]), "binarySha256": hex.EncodeToString(a.executableHash[:]),
		"configSha256": hex.EncodeToString(a.configurationHash[:])}); err != nil {
		return nil, err
	}
	if err := record.Sync(); err != nil {
		return nil, err
	}
	lease, err := os.Open(a.directory)
	if err != nil {
		return nil, err
	}
	defer lease.Close()
	if err := lease.Sync(); err != nil {
		return nil, err
	}
	// A lifetime context must not kill the resolver before preferences restore.
	cmd := exec.Command(a.executable)
	cmd.Env = env
	cmd.Dir = a.directory
	if err := cmd.Start(); err != nil {
		return nil, errors.New("guarded resolver direct launch failed")
	}
	if err := encoder.Encode(map[string]any{"state": "started", "pidDiagnostic": cmd.Process.Pid}); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	if err := record.Sync(); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	return &guardedResolver{cmd: cmd, generation: a.generation}, nil
}

func (r *guardedResolver) stopAfterExactUndo(ctx context.Context, undo func(context.Context) (guardedUndoReadback, error)) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cmd == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	actual, err := undo(ctx)
	if err != nil {
		return fmt.Errorf("guarded DNS undo not verified: %w", err)
	}
	if !actual.restored || actual.generation != r.generation {
		return errors.New("guarded DNS undo does not match the owned resolver generation")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Never read a PID from the journal, call a global service stop, or restart.
	if err := r.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	_ = r.cmd.Wait()
	r.cmd = nil
	return nil
}
