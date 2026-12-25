// Package service installs and removes the desktop service with the OS's service manager: a launchd daemon on macOS, a systemd
// unit on Linux. The service runs as root (the tun needs it), starts at boot, and is restarted if it exits: the app's update
// restarts it by letting it exit.
package service

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"text/template"
	"time"
)

// Spec is what to install.
type Spec struct {
	// Name is the service's identity: the launchd label suffix, the unit name, the socket and state names (`splitroute-next`).
	Name string
	// Binary is the executable to install. Install copies it to a root-owned place (InstalledPath) and the manager runs the copy
	// with `watch`: the service runs as root, so it must never run a file the user can replace (an app bundle is theirs).
	Binary string
}

var plistTmpl = template.Must(template.New("plist").Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{{.Label}}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{{.Binary}}</string>
		<string>watch</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardErrorPath</key>
	<string>/var/log/{{.Name}}.log</string>
	<key>StandardOutPath</key>
	<string>/var/log/{{.Name}}.log</string>
</dict>
</plist>
`))

var unitTmpl = template.Must(template.New("unit").Parse(`[Unit]
Description=Split Route service ({{.Name}})
After=network-online.target
Wants=network-online.target

[Service]
ExecStart={{.Binary}} watch
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
`))

// InstalledPath is where the root-owned copy of the binary lives.
func InstalledPath(goos, name string) string {
	if goos == "darwin" {
		return "/Library/Application Support/" + name + "/splitrouted"
	}
	return "/usr/local/lib/" + name + "/splitrouted"
}

// Label is the launchd label of a service.
func Label(name string) string { return "io.github.aliraghebi." + name }

// PlistPath is where the launchd daemon's file goes.
func PlistPath(name string) string { return "/Library/LaunchDaemons/" + Label(name) + ".plist" }

// UnitPath is where the systemd unit goes.
func UnitPath(name string) string { return "/etc/systemd/system/" + name + ".service" }

// validName is a name that is safe in a file name, a label and an XML text.
func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

func (s Spec) check() error {
	if !validName(s.Name) {
		return fmt.Errorf("service name %q: lowercase letters, digits and - only", s.Name)
	}
	if !filepath.IsAbs(s.Binary) || strings.ContainsAny(s.Binary, "\n\r\x00") {
		return fmt.Errorf("the service binary %q must be an absolute path", s.Binary)
	}
	return nil
}

// Render is the service manager's file for s on goos: it runs the installed copy.
func Render(goos string, s Spec) (string, error) {
	if err := s.Check(); err != nil {
		return "", err
	}
	var b bytes.Buffer
	bin := InstalledPath(goos, s.Name)
	switch goos {
	case "darwin":
		err := plistTmpl.Execute(&b, map[string]string{"Label": Label(s.Name), "Name": s.Name, "Binary": html.EscapeString(bin)})
		return b.String(), err
	case "linux":
		err := unitTmpl.Execute(&b, map[string]string{"Name": s.Name, "Binary": bin})
		return b.String(), err
	}
	return "", fmt.Errorf("no service manager for %s yet", goos)
}

// Check reports why s can't be installed.
func (s Spec) Check() error { return s.check() }

// runner runs a manager command; tests replace it.
type runner func(name string, args ...string) (string, error)

func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

// sleep is time.Sleep; tests replace it.
var sleep = time.Sleep

// waitUnloaded polls until launchd has no service at target, for at most about 20 seconds. It asks often: the VPN is down meanwhile.
func waitUnloaded(r runner, target string) {
	for i := 0; i < 200; i++ {
		if _, err := r("/bin/launchctl", "print", target); err != nil {
			return // "Could not find service": it is gone
		}
		sleep(100 * time.Millisecond)
	}
}

// Install writes the manager's file and starts the service. Run as root. Installing again replaces the file and restarts the
// service, so an updated binary takes over.
func Install(s Spec) error { return install(runtime.GOOS, s, run, os.WriteFile, copyBinary) }

// Uninstall stops the service and removes the manager's file. The kill switch's rules are removed by the service on its own
// stop path or by `killswitch off`; this does not touch them.
func Uninstall(name string) error { return uninstall(runtime.GOOS, name, run, os.Remove) }

func install(goos string, s Spec, r runner, write func(string, []byte, os.FileMode) error, cp func(src, dst string) error) error {
	text, err := Render(goos, s)
	if err != nil {
		return err
	}
	if err := cp(s.Binary, InstalledPath(goos, s.Name)); err != nil {
		return fmt.Errorf("installing the binary: %w", err)
	}
	// macOS checks a new program at its first start, which takes it a second. Do that now, while the old service still runs: from here on
	// the VPN is down until the new one answers. One that can't start leaves the old service running.
	if out, err := r(InstalledPath(goos, s.Name), "version"); err != nil {
		return fmt.Errorf("the new program doesn't start: %w: %s", err, strings.TrimSpace(out))
	}
	switch goos {
	case "darwin":
		p := PlistPath(s.Name)
		target := "system/" + Label(s.Name)
		_, _ = r("/bin/launchctl", "bootout", target) // an older copy, if any
		// bootout returns while the old service is still shutting down (a running one takes seconds to stop its engine); bootstrapping
		// at once fails with "Input/output error". Wait until launchd no longer knows it.
		waitUnloaded(r, target)
		if err := write(p, []byte(text), 0o644); err != nil {
			return err
		}
		var out string
		var err error
		for attempt := 0; attempt < 24; attempt++ {
			if out, err = r("/bin/launchctl", "bootstrap", "system", p); err == nil {
				return nil
			}
			sleep(250 * time.Millisecond) // still tearing down, or launchd busy: the same call a moment later works
		}
		return fmt.Errorf("launchctl bootstrap: %w: %s", err, strings.TrimSpace(out))
	case "linux":
		if err := write(UnitPath(s.Name), []byte(text), 0o644); err != nil {
			return err
		}
		for _, args := range [][]string{{"daemon-reload"}, {"enable", s.Name + ".service"}, {"restart", s.Name + ".service"}} {
			if out, err := r("systemctl", args...); err != nil {
				return fmt.Errorf("systemctl %s: %w: %s", args[0], err, strings.TrimSpace(out))
			}
		}
		return nil
	}
	return fmt.Errorf("no service manager for %s yet", goos)
}

func uninstall(goos, name string, r runner, remove func(string) error) error {
	if !validName(name) {
		return fmt.Errorf("service name %q: lowercase letters, digits and - only", name)
	}
	switch goos {
	case "darwin":
		_, _ = r("/bin/launchctl", "bootout", "system/"+Label(name))
		if err := remove(PlistPath(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := remove(InstalledPath(goos, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	case "linux":
		_, _ = r("systemctl", "disable", "--now", name+".service")
		if err := remove(UnitPath(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := remove(InstalledPath(goos, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		_, _ = r("systemctl", "daemon-reload")
		return nil
	}
	return fmt.Errorf("no service manager for %s yet", goos)
}

// copyBinary puts src at dst, owned by the caller (root) and writable by no one else, through a temp file and a rename so a
// running service's file is replaced whole.
func copyBinary(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", src)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
