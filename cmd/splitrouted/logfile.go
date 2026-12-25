//go:build darwin || linux

package main

import (
	"context"
	"io"
	"log"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const (
	logMax  = 5 << 20 // the log file is cut when it is larger
	logKeep = 1 << 20 // to its last part
)

// logPath is where launchd sends this program's output (platform/service's plist). On Linux it goes to the journal, which has limits of
// its own.
const logPath = "/var/log/" + name + ".log"

// keepLogSmall looks after the log file until ctx ends: launchd only ever adds to it. Errors in it can name the sites a person opened, so
// root alone may read it.
func keepLogSmall(ctx context.Context, path string) {
	if _, err := os.Stat(path); err != nil {
		return
	}
	// Every write goes to the end, wherever that is after a cut.
	for _, fd := range []uintptr{os.Stdout.Fd(), os.Stderr.Fd()} {
		if flags, err := unix.FcntlInt(fd, unix.F_GETFL, 0); err == nil {
			_, _ = unix.FcntlInt(fd, unix.F_SETFL, flags|unix.O_APPEND)
		}
	}
	if err := os.Chmod(path, 0o600); err != nil {
		log.Printf("log file: %v", err)
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if err := cutLog(path, logMax, logKeep); err != nil {
			log.Printf("log file: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// cutLog leaves the last keep bytes, from the start of a line, of a file larger than limit. The file stays the same one, for this program
// has it open; a line written during the cut may be lost.
func cutLog(path string, limit, keep int64) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= limit {
		return err
	}
	last, err := io.ReadAll(io.NewSectionReader(f, info.Size()-keep, keep))
	if err != nil {
		return err
	}
	for i, b := range last {
		if b == '\n' {
			last = last[i+1:]
			break
		}
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err = f.Write(last)
	return err
}
