//go:build unix

package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestReloadSignals(t *testing.T) {
	if os.Getenv("ACKRELAY_RELOAD_TEST_PROCESS") == "1" {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		reloads := reloadSignals(ctx)
		fmt.Println("ready")
		<-reloads
		fmt.Println("reloaded")
		cancel()
		for range reloads {
		}
		fmt.Println("stopped")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReloadSignals$")
	cmd.Env = append(os.Environ(), "ACKRELAY_RELOAD_TEST_PROCESS=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() || scanner.Text() != "ready" {
		t.Fatalf("startup: %q %v", scanner.Text(), scanner.Err())
	}
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if !scanner.Scan() || scanner.Text() != "reloaded" {
		t.Fatalf("reload signal: %q %v", scanner.Text(), scanner.Err())
	}
	if !scanner.Scan() || scanner.Text() != "stopped" {
		t.Fatalf("cleanup: %q %v", scanner.Text(), scanner.Err())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}
