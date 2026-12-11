package engine

// The selection half of the Windows tree kill (see spawn_windows.go). It makes
// no OS calls, so it is tested on every platform.

// procRef identifies a process. start is its creation time (0 = unknown);
// together with pid it tells a process from a later one reusing the number.
type procRef struct {
	pid, ppid int
	start     int64
}

// killRoots returns the identities a hard kill starts from: the engine and the
// tool pids it recorded. A recorded pid has no start time of its own, so it is
// accepted only if its current holder started no earlier than the engine; one
// with no holder still anchors the orphans it left behind. Without the
// engine's start time nothing is returned.
func killRoots(engine procRef, recorded []int, snapshot []procRef) []procRef {
	if engine.start <= 0 {
		return nil
	}
	live := make(map[int]procRef, len(snapshot))
	for _, p := range snapshot {
		live[p.pid] = p
	}
	roots := []procRef{engine}
	for _, pid := range recorded {
		if !killable(pid) {
			continue
		}
		p, ok := live[pid]
		switch {
		case !ok:
			roots = append(roots, procRef{pid: pid, start: engine.start})
		case p.start >= engine.start:
			roots = append(roots, p)
		}
	}
	return roots
}

// processTree returns the processes in snapshot that are one of roots or
// descend from one, parents before children. A child must not predate its
// parent, and one that started after a different process took over the
// parent's pid belongs to that process. self is never returned or descended
// through, and neither is a process whose start time is unknown.
func processTree(roots, snapshot []procRef, self int) []procRef {
	live := make(map[int]procRef, len(snapshot))
	children := map[int][]procRef{}
	for _, p := range snapshot {
		live[p.pid] = p
		children[p.ppid] = append(children[p.ppid], p)
	}
	var tree []procRef
	seen := map[int]bool{}
	add := func(p procRef) {
		if !seen[p.pid] && p.pid != self && killable(p.pid) && p.start > 0 {
			seen[p.pid] = true
			tree = append(tree, p)
		}
	}
	descend := func(parent procRef) {
		if parent.pid == self || !killable(parent.pid) {
			return
		}
		owner, held := live[parent.pid]
		for _, c := range children[parent.pid] {
			if c.start < parent.start || (held && owner.start != parent.start && c.start >= owner.start) {
				continue
			}
			add(c)
		}
	}
	for _, r := range roots {
		if p, ok := live[r.pid]; ok && p.start == r.start {
			add(p)
		}
	}
	for _, r := range roots {
		descend(r)
	}
	for i := 0; i < len(tree); i++ { // tree grows while it is walked
		descend(tree[i])
	}
	return tree
}

// killable excludes the Windows idle (0) and System (4) processes and any
// number that cannot be a pid.
func killable(pid int) bool { return pid > 4 }
