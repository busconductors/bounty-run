package runstore

import (
	"fmt"
	"math"
	"syscall"
)

// processQueryLimitedInformation is not exported by package syscall.
const processQueryLimitedInformation = 0x1000

// PIDStart returns the creation time of pid as the raw FILETIME value (100 ns
// intervals since 1601-01-01 UTC). The engine must record pid_start in the
// same unit for Alive to match it.
func PIDStart(pid int) (int64, error) {
	h, err := openProcess(pid, processQueryLimitedInformation)
	if err != nil {
		return 0, err
	}
	defer syscall.CloseHandle(h)
	return creationTime(h)
}

// Alive reports whether pid is still running and was created at pidStart
// (guards against PID reuse). An exited process remains openable while any
// handle to it exists, so the wait state is checked as well.
func Alive(pid int, pidStart int64) bool {
	h, err := openProcess(pid, processQueryLimitedInformation|syscall.SYNCHRONIZE)
	if err != nil {
		return false
	}
	defer syscall.CloseHandle(h)
	if st, err := creationTime(h); err != nil || st != pidStart {
		return false
	}
	ev, err := syscall.WaitForSingleObject(h, 0)
	return err == nil && ev == uint32(syscall.WAIT_TIMEOUT)
}

func openProcess(pid int, access uint32) (syscall.Handle, error) {
	if pid <= 0 || uint64(pid) > math.MaxUint32 {
		return 0, fmt.Errorf("runstore: invalid pid %d", pid)
	}
	return syscall.OpenProcess(access, false, uint32(pid))
}

func creationTime(h syscall.Handle) (int64, error) {
	var created, exited, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return 0, err
	}
	return int64(created.HighDateTime)<<32 | int64(created.LowDateTime), nil
}
