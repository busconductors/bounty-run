package ui

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// fixtureStage is one row of contract/stages.v1.json, generated from the
// engine's runner/stage_registry.STAGES.
type fixtureStage struct {
	ID     string  `json:"id"`
	OptIn  bool    `json:"opt_in"`
	Parent *string `json:"parent"`
}

func loadStageFixture(t *testing.T) []fixtureStage {
	t.Helper()
	b, err := os.ReadFile("../../../contract/stages.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []fixtureStage
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

// nonStageToggles are toggle/flag tokens that are not top-level stages:
// modifier and authorization flags, and the origin_deep sub-step (naabu is the opt-in flag of the ports child stage).
var nonStageToggles = []string{"amass", "nmap-full", "naabu", "allow-private", "allow-public", "origin_deep"}

func TestStageListsMatchContractFixture(t *testing.T) {
	rows := loadStageFixture(t)
	var top, optIn, all []string
	for _, r := range rows {
		all = append(all, r.ID)
		if r.Parent == nil {
			top = append(top, r.ID)
			if r.OptIn {
				optIn = append(optIn, r.ID)
			}
		}
	}
	if !slices.Equal(stageIDs, top) {
		t.Errorf("stageIDs = %v, want fixture top-level ids %v", stageIDs, top)
	}
	for _, id := range optIn {
		if !optInFlags[id] {
			t.Errorf("opt-in stage %q missing from optInFlags", id)
		}
	}
	for id := range optInFlags {
		if !slices.Contains(all, id) && !slices.Contains(nonStageToggles, id) {
			t.Errorf("optInFlags key %q is neither a fixture stage nor a known non-stage flag", id)
		}
	}
	for _, tg := range toggles {
		if !slices.Contains(all, tg.id) && !slices.Contains(nonStageToggles, tg.id) {
			t.Errorf("toggle %q is neither a fixture stage nor a known non-stage flag", tg.id)
		}
	}
	for _, id := range top {
		found := false
		for _, tg := range toggles {
			found = found || tg.id == id
		}
		if !found {
			t.Errorf("fixture stage %q has no toggle", id)
		}
	}
}
