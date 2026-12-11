package engine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/busconductors/bounty-run/core/runstore"
)

// Not exported by package syscall.
const (
	createNoWindow                 = 0x08000000
	processQueryLimitedInformation = 0x1000
	errorInvalidParameter          = syscall.Errno(87) // OpenProcess: no such pid
)

// killPasses bounds how often HardKill looks for processes spawned while it
// was killing their parents.
const killPasses = 3

// detachedSysProcAttr gives the engine its own process group (so a Ctrl+C in
// the app's console does not reach it) and a hidden console that its tools
// inherit. No job object is involved, so the engine outlives the app.
func detachedSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | createNoWindow}
}

// HardKill terminates the engine, the tools listed in dir/pids and all their
// descendants. Windows has no process-group kill, so the tree is rebuilt from
// parent pids; info.PGID is not used. Because numbers are reused, a process is
// terminated only when its start time fits the run (see killRoots and
// processTree), and the calling process is never terminated.
func HardKill(info runstore.RunInfo, dir string) error {
	var recorded []int
	if b, err := os.ReadFile(filepath.Join(dir, "pids")); err == nil {
		for _, l := range strings.Fields(string(b)) {
			if n, err := strconv.Atoi(l); err == nil {
				recorded = append(recorded, n)
			}
		}
	}
	var (
		roots []procRef
		errs  []error
	)
	tried := map[procRef]bool{}
	for pass := 0; pass < killPasses; pass++ {
		snapshot, err := processSnapshot()
		if err != nil {
			return errors.Join(append(errs, fmt.Errorf("list processes: %w", err))...)
		}
		if pass == 0 {
			roots = killRoots(procRef{pid: info.PID, start: info.PIDStart}, recorded, snapshot)
		}
		found := false
		for _, p := range processTree(roots, snapshot, os.Getpid()) {
			if tried[p] {
				continue
			}
			tried[p], found = true, true
			roots = append(roots, p) // anything it spawned meanwhile is ours too
			if err := terminate(p); err != nil {
				errs = append(errs, fmt.Errorf("kill pid %d: %w", p.pid, err))
			}
		}
		if !found {
			break
		}
	}
	return errors.Join(errs...)
}

// processSnapshot lists every process. start is 0 where it cannot be queried,
// as for processes of other users.
func processSnapshot() ([]procRef, error) {
	h, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.CloseHandle(h)
	e := syscall.ProcessEntry32{}
	e.Size = uint32(unsafe.Sizeof(e))
	var out []procRef
	for err = syscall.Process32First(h, &e); err == nil; err = syscall.Process32Next(h, &e) {
		start, _ := runstore.PIDStart(int(e.ProcessID))
		out = append(out, procRef{pid: int(e.ProcessID), ppid: int(e.ParentProcessID), start: start})
	}
	if !errors.Is(err, syscall.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return out, nil
}

// terminate kills p if its pid still belongs to it. A process that is already
// gone is not an error.
func terminate(p procRef) error {
	h, err := syscall.OpenProcess(syscall.PROCESS_TERMINATE|processQueryLimitedInformation, false, uint32(p.pid))
	if err != nil {
		if errors.Is(err, errorInvalidParameter) || !runstore.Alive(p.pid, p.start) {
			return nil
		}
		return err
	}
	// The open handle keeps the pid from being reused, so this check holds for
	// the process that gets terminated.
	defer syscall.CloseHandle(h)
	if start, err := runstore.PIDStart(p.pid); err != nil || start != p.start {
		return nil
	}
	if err := syscall.TerminateProcess(h, 1); err != nil && runstore.Alive(p.pid, p.start) {
		return err
	}
	return nil
}
