//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestGuardedResolverOwnsActualGoChildAndRestoresBeforeStopping(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "bez-smart-dns-go")
	buildCtx, abortBuild := context.WithTimeout(context.Background(), 90*time.Second)
	defer abortBuild()
	build := exec.CommandContext(buildCtx, "go", "build", "-trimpath", "-o", exe, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("actual Go build: %v: %s", err, out)
	}
	if err := os.Chmod(exe, 0755); err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := tcp.Addr().(*net.TCPAddr).Port
	tcp.Close()
	config := filepath.Join(dir, "config.json")
	payload := map[string]any{
		"standaloneDns":   map[string]any{"host": "127.0.0.1", "dnsPort": port, "answerMode": "local_tun", "ruleScope": "desktop"},
		"defaultClientId": "disposable",
		"clients":         map[string]any{"disposable": map[string]any{"enabled": true}},
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(config, data, 0600); err != nil {
		t.Fatal(err)
	}
	exeData, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	generation := sha256.Sum256([]byte("disposable exact generation"))
	admission := guardedResolverAdmission{generation: generation, executable: exe, executableHash: sha256.Sum256(exeData), configuration: config, configurationHash: sha256.Sum256(data), directory: dir}
	wrong := admission
	wrong.configurationHash = [32]byte{}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if child, err := launchGuardedResolver(ctx, wrong); err == nil || child != nil {
		t.Fatal("unreviewed config admitted")
	}
	child, err := launchGuardedResolver(ctx, admission)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { child.disposeFixture() })
	if duplicate, err := launchGuardedResolver(ctx, admission); err == nil || duplicate != nil {
		t.Fatal("duplicate guarded child admitted")
	}
	if receipt, err := os.ReadFile(filepath.Join(dir, "resolver-owner")); err != nil ||
		!bytes.Contains(receipt, []byte(`"state":"prelaunch"`)) ||
		!bytes.Contains(receipt, []byte(`"state":"started"`)) {
		t.Fatalf("guarded owner did not durably record prelaunch and start: %v", err)
	}

	probe := func() error {
		conn, err := net.DialTimeout("udp4", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
		query := []byte{0x42, 0x68, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 13}
		query = append(query, []byte("bez-smart-dns")...)
		query = append(query, 7)
		query = append(query, []byte("invalid")...)
		query = append(query, 0, 0, 1, 0, 1)
		if _, err := conn.Write(query); err != nil {
			return err
		}
		result := make([]byte, 128)
		n, err := conn.Read(result)
		if err != nil {
			return err
		}
		if n < len(query)+16 || binary.BigEndian.Uint16(result[:2]) != 0x4268 || binary.BigEndian.Uint16(result[6:8]) != 1 ||
			string(result[n-4:n]) != string([]byte{127, 0, 0, 1}) {
			return fmt.Errorf("unexpected fixed DNS answer")
		}
		return nil
	}
	for err = probe(); err != nil && ctx.Err() == nil; err = probe() {
		time.Sleep(40 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("actual resolver never answered: %v", err)
	}
	wrongGeneration := generation
	wrongGeneration[0] ^= 1
	if err := child.stopAfterExactUndo(ctx, func(context.Context) (guardedUndoReadback, error) {
		return guardedUndoReadback{generation: wrongGeneration, restored: true}, nil
	}); err == nil {
		t.Fatal("crossed undo unexpectedly authorized stop")
	}
	if err := probe(); err != nil {
		t.Fatalf("resolver stopped without matching undo: %v", err)
	}
	if err := child.stopAfterExactUndo(ctx, func(context.Context) (guardedUndoReadback, error) {
		if err := probe(); err != nil {
			t.Fatalf("resolver died before restoration/readback barrier: %v", err)
		}
		return guardedUndoReadback{generation: generation, restored: true}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := probe(); err == nil {
		t.Fatal("owned resolver still serving after exact undo")
	}
}

// Test-only cleanup, deliberately absent from the production prototype.
func (r *guardedResolver) disposeFixture() {
	if r.cmd != nil {
		_ = r.cmd.Process.Kill()
		_ = r.cmd.Wait()
	}
}
