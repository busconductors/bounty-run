package engine

import "github.com/busconductors/bounty-run/core/runstore"

// procGone reports whether the process started at pidStart has ended: it is
// missing, has exited, or the pid now belongs to a different process.
func procGone(pid int, pidStart int64) bool {
	return !runstore.Alive(pid, pidStart)
}
