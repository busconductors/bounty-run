package engine

import (
	"slices"
	"testing"
)

// procRef is {pid, ppid, start}.
func pidsOf(ps []procRef) []int {
	out := make([]int, len(ps))
	for i, p := range ps {
		out[i] = p.pid
	}
	return out
}

func TestProcessTreeDescendantsParentsFirst(t *testing.T) {
	snap := []procRef{
		{300, 200, 30}, // grandchild listed before its parent
		{200, 100, 20},
		{100, 50, 10},
		{400, 50, 15}, // sibling of the root
	}
	got := pidsOf(processTree([]procRef{{pid: 100, start: 10}}, snap, 999))
	if want := []int{100, 200, 300}; !slices.Equal(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
}

// Windows never rewrites a parent pid, so a process older than the "parent"
// belongs to an earlier holder of that number.
func TestProcessTreeSkipsStaleParentLink(t *testing.T) {
	snap := []procRef{{100, 1, 50}, {200, 100, 20}}
	got := pidsOf(processTree([]procRef{{pid: 100, start: 50}}, snap, 999))
	if want := []int{100}; !slices.Equal(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
}

// The root is dead and its pid reused: spare the new owner and its children,
// still reach the orphans of the original.
func TestProcessTreeReusedRootPid(t *testing.T) {
	snap := []procRef{{100, 1, 80}, {200, 100, 20}, {300, 100, 90}}
	got := pidsOf(processTree([]procRef{{pid: 100, start: 10}}, snap, 999))
	if want := []int{200}; !slices.Equal(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
}

// The app is never killed, nor reached through: its other children are other
// engines.
func TestProcessTreeSparesSelfAndSystem(t *testing.T) {
	snap := []procRef{{100, 1, 10}, {500, 100, 20}, {600, 500, 30}, {4, 100, 20}, {700, 100, 0}}
	got := pidsOf(processTree([]procRef{{pid: 100, start: 10}}, snap, 500))
	if want := []int{100}; !slices.Equal(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
}

func TestKillRoots(t *testing.T) {
	engine := procRef{pid: 100, start: 50}
	snap := []procRef{
		{200, 100, 60}, // live tool started after the engine
		{300, 1, 40},   // recorded number now held by an older process
	}
	got := killRoots(engine, []int{200, 300, 400, 1}, snap)
	want := []procRef{engine, {pid: 200, ppid: 100, start: 60}, {pid: 400, start: 50}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
	// Without the engine's start time nothing can be identified.
	if got := killRoots(procRef{pid: 100}, []int{200}, snap); len(got) != 0 {
		t.Errorf("unknown engine start: got %v", got)
	}
}
