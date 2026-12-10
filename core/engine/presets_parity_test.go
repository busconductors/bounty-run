package engine

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type fixtureStage struct {
	ID     string  `json:"id"`
	OptIn  bool    `json:"opt_in"`
	Parent *string `json:"parent"`
}

func loadStageFixture(t *testing.T) []fixtureStage {
	t.Helper()
	b, err := os.ReadFile("../../contract/stages.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []fixtureStage
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

// nonStageFlags are bool Argv flags that are not pipeline stages: modifier,
// authorization and engine-tuning switches.
var nonStageFlags = []string{
	"amass", "nmap-full", "naabu", "allow-private", "allow-public", "findomain",
	"no-subs-cache", "no-oast", "verify-tls", "no-evidence", "evidence-unredacted",
	"refresh-ipintel", "ipintel-offline", "no-track",
}

// nonStagePresetTokens are preset Stages entries that are not fixture stages.
var nonStagePresetTokens = []string{}

func TestOptionsArgvMatchContractFixture(t *testing.T) {
	rows := loadStageFixture(t)
	var optIn, all []string
	for _, r := range rows {
		all = append(all, r.ID)
		if r.Parent == nil && r.OptIn {
			optIn = append(optIn, r.ID)
		}
	}

	o := Options{Target: "a.com"}
	v := reflect.ValueOf(&o).Elem()
	for i := 0; i < v.NumField(); i++ {
		if f := v.Field(i); f.Kind() == reflect.Bool {
			f.SetBool(true)
		}
	}
	// Flags every invocation carries (--events, --no-banner) are not toggles.
	base := Argv(Options{Target: "a.com"}, "/d")
	var flags []string
	for _, a := range Argv(o, "/d") {
		if strings.HasPrefix(a, "--") && !slices.Contains(base, a) {
			flags = append(flags, strings.TrimPrefix(a, "--"))
		}
	}
	for _, id := range optIn {
		if !slices.Contains(flags, id) {
			t.Errorf("opt-in stage %q has no Options bool emitting --%s in Argv", id, id)
		}
	}
	for _, f := range flags {
		if !slices.Contains(all, f) && !slices.Contains(nonStageFlags, f) {
			t.Errorf("Argv flag --%s is neither a fixture stage nor a known non-stage flag", f)
		}
	}
}

func TestPresetsMatchContractFixture(t *testing.T) {
	rows := loadStageFixture(t)
	var optIn, all []string
	for _, r := range rows {
		all = append(all, r.ID)
		if r.Parent == nil && r.OptIn {
			optIn = append(optIn, r.ID)
		}
	}
	for _, p := range Presets() {
		for _, s := range p.Stages {
			if !slices.Contains(all, s) && !slices.Contains(nonStagePresetTokens, s) {
				t.Errorf("preset %s references %q, absent from the fixture", p.ID, s)
			}
		}
		if p.ID != "deep" {
			continue
		}
		for _, id := range optIn {
			if !slices.Contains(p.Stages, id) {
				t.Errorf("deep preset omits opt-in stage %q", id)
			}
		}
	}
}
