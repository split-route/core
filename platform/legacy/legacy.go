//go:build darwin || linux

// Package legacy handles what earlier macOS versions left: a cleanup of routes, DNS and processes, and a one-time export of
// root-only files the app now owns. Delete it when no version that needs it is left.
package legacy

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Cleanup removes what earlier versions left on the system and nothing
// else. Versions before 0.11 added kernel routes next to the user's VPN (recorded
// in state.json), applied tunnel addresses, routes and DNS through a helper
// (undo lists in tunnels/net-*.json) and ran engine processes (pid files). This
// version has no route code, so without this those routes would stay until a
// reboot. It runs at every start and is a no-op once the files are gone.
func (a *Install) Cleanup() {
	a.cleanupRoutes()
	a.cleanupUndo()
	a.cleanupProcesses()
	if err := os.RemoveAll(filepath.Join(a.StateDir, "rulesets")); err != nil {
		log.Printf("legacy: %v", err)
	}
}

// Install is the state directory of an earlier version.
type Install struct {
	StateDir string
	// RunDir is where an earlier version kept its engine pid files; empty is its default.
	RunDir string

	// Tests replace these; nil runs the real command.
	exec  func(name string, args []string, stdin string) error
	query func(name string, args ...string) (string, error)
}

func (a *Install) tunnelsDir() string { return filepath.Join(a.StateDir, "tunnels") }

func (a *Install) runCmd(name string, args []string, stdin string) error {
	if a.exec != nil {
		return a.exec(name, args, stdin)
	}
	c := exec.Command(name, args...)
	c.Stdin = strings.NewReader(stdin)
	return c.Run()
}

func (a *Install) queryCmd(name string, args ...string) (string, error) {
	if a.query != nil {
		return a.query(name, args...)
	}
	out, err := exec.Command(name, args...).Output()
	return string(out), err
}

// cleanupRoutes deletes the routes state.json lists, by exact prefix.
func (a *Install) cleanupRoutes() {
	path := filepath.Join(a.StateDir, "state.json")
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		log.Printf("legacy: %v", err)
		return
	}
	var st struct {
		Routes []struct {
			Prefix string `json:"prefix"`
		} `json:"routes"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		log.Printf("legacy: state.json: %v (leaving it)", err)
		return
	}
	removed := 0
	for _, r := range st.Routes {
		p, err := netip.ParsePrefix(r.Prefix) // never run text that isn't a prefix
		if err != nil {
			continue
		}
		args := []string{"-n", "delete", "-net", p.String()}
		if p.Addr().Is6() {
			args = []string{"-n", "delete", "-inet6", "-net", p.String()}
		}
		if a.runCmd("/sbin/route", args, "") == nil {
			removed++
		}
	}
	log.Printf("legacy: removed %d of %d routes left by an earlier version", removed, len(st.Routes))
	if err := os.Remove(path); err != nil {
		log.Printf("legacy: %v", err)
	}
}

// undoTools are the only programs a recorded undo list may run.
var undoTools = []string{"/sbin/route", "/sbin/ifconfig", "/usr/sbin/scutil"}

// cleanupUndo runs the undo lists an earlier helper recorded: only the
// three tools above, and only commands that were recorded as safe to fail.
func (a *Install) cleanupUndo() {
	files, _ := filepath.Glob(filepath.Join(a.tunnelsDir(), "net-*.json"))
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil {
			var l map[string][]struct {
				Name  string   `json:"name"`
				Args  []string `json:"args"`
				Stdin string   `json:"stdin"`
				Soft  bool     `json:"soft"`
			}
			if json.Unmarshal(b, &l) == nil {
				for _, c := range append(l["setup"], l["hosts"]...) {
					if c.Soft && slices.Contains(undoTools, c.Name) {
						_ = a.runCmd(c.Name, c.Args, c.Stdin)
					}
				}
			}
		}
		_ = os.Remove(f)
	}
}

// cleanupProcesses stops engine processes an earlier service left behind
// (macOS has no parent-death signal). Only a process whose command is the
// engine's copy in the run dir is signaled.
func (a *Install) cleanupProcesses() {
	runDir := "/var/run/splitroute-tunnels"
	if a.RunDir != "" {
		runDir = a.RunDir
	}
	pids, _ := filepath.Glob(filepath.Join(runDir, "*.pid"))
	for _, f := range pids {
		if b, err := os.ReadFile(f); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 1 {
				if out, err := a.queryCmd("ps", "-p", strconv.Itoa(pid), "-o", "command="); err == nil && strings.Contains(out, "splitroute-engine") {
					_ = syscall.Kill(pid, syscall.SIGTERM)
					time.Sleep(200 * time.Millisecond)
					_ = syscall.Kill(pid, syscall.SIGKILL)
				}
			}
		}
		_ = os.Remove(f)
	}
}
