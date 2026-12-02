//go:build darwin || linux

package poc

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// Credential-free hosted fixture only. A zero-signal query of a group is
// not a descendant census, identity pin or authorization to signal it.
func syntheticGroupPresent(pgid int) (bool, error) {
	if pgid <= 1 || pgid == syscall.Getpgrp() {
		return false, errors.New("invalid fixture process group")
	}
	err := syscall.Kill(-pgid, 0)
	if err == nil || errors.Is(err, syscall.EPERM) {
		return true, nil
	}
	if errors.Is(err, syscall.ESRCH) {
		return false, nil
	}
	return false, errors.New("fixture group observation unavailable")
}

func TestNativeGroupFixture(t *testing.T) {
	switch os.Getenv("P00_GROUP_FIXTURE") {
	case "parent_group", "parent_session":
		cmd := exec.Command(os.Args[0], "-test.run=^TestNativeGroupFixture$")
		cmd.Env = []string{"P00_GROUP_FIXTURE=descendant"}
		cmd.Stdin, cmd.Stdout = os.Stdin, os.Stdout
		cmd.Stderr = io.Discard
		if os.Getenv("P00_GROUP_FIXTURE") == "parent_session" {
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		}
		if cmd.Start() != nil {
			os.Exit(21)
		}
		// The deliberately short-lived parent does not wait for this
		// descendant. The outer test owns the release pipe.
		os.Exit(0)
	case "descendant":
		// Fixed readiness and release frames only. No inherited test
		// credentials; the fixture exits on EOF or its own deadline.
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			close(done)
		}()
		if _, err := fmt.Fprintln(os.Stdout, "fixture-ready"); err != nil {
			os.Exit(22)
		}
		select {
		case <-done:
			if _, err := fmt.Fprintln(os.Stdout, "fixture-released"); err != nil {
				os.Exit(23)
			}
			os.Exit(0)
		case <-time.After(25 * time.Second):
			os.Exit(24)
		}
	}
}

func TestNativeDirectExitDoesNotProveContainment(t *testing.T) {
	for _, tc := range []struct {
		mode string
		groupPresent bool
	}{
		{"parent_group", true},
		{"parent_session", false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			input, release, err := os.Pipe()
			if err != nil { t.Fatal(err) }
			defer input.Close()
			defer release.Close()
			output, writer, err := os.Pipe()
			if err != nil { t.Fatal(err) }
			defer output.Close()
			defer writer.Close()
			if err := output.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
				t.Fatal("fixture read deadline unavailable")
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestNativeGroupFixture$")
			cmd.Env = []string{"P00_GROUP_FIXTURE=" + tc.mode}
			cmd.Stdin, cmd.Stdout, cmd.Stderr = input, writer, io.Discard
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if err := cmd.Start(); err != nil { t.Fatal(err) }
			_ = input.Close()
			_ = writer.Close()
			pgid := cmd.Process.Pid
			evidence, err := WaitJobProcess(cmd)
			if err != nil || !evidence.Started || !evidence.Exited || !evidence.ExitZero {
				t.Fatal("direct parent natural exit not verified")
			}
			reader := bufio.NewReader(output)
			line, err := reader.ReadString('\n')
			if err != nil || line != "fixture-ready\n" {
				t.Fatal("descendant readiness not observed")
			}
			present, err := syntheticGroupPresent(pgid)
			if err != nil || present != tc.groupPresent {
				t.Fatal("unexpected fixture group observation")
			}
			// The release acknowledgement after the parent was reaped and
			// after the group query independently demonstrates survival.
			_ = release.Close()
			line, err = reader.ReadString('\n')
			if err != nil || line != "fixture-released\n" {
				t.Fatal("descendant survival not observed")
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatal("fixture output did not close")
			}
		})
	}
}
