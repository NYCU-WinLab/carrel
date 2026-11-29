package carrel

import (
	"encoding/json"
	"testing"

	"github.com/NYCU-WinLab/carrel/plugins/tag"
)

// tagPluginInfo is the tag plugin's Describe as an agent reports it.
func tagPluginInfo() PluginInfo {
	d := tag.Describe()
	pl := PluginInfo{Name: d.Name, Version: d.Version, Contract: d.Contract, Supported: true}
	for _, op := range d.Operations {
		pl.Operations = append(pl.Operations, PluginOperation{Name: op.Name, Description: op.Description, Params: json.RawMessage(op.ParamsSchema),
			Member: op.Member, ReadOnly: op.ReadOnly, Destructive: op.Destructive, Idempotent: op.Idempotent, Toolset: op.Toolset, DryRun: op.DryRun,
			ObjectKind: op.ObjectKind, ObjectEffect: op.ObjectEffect, ObjectParam: op.ObjectParam, Stopped: op.Stopped, Rewinds: op.Rewinds, Confirm: op.Confirm})
	}
	for _, q := range d.Quota {
		pl.Quota = append(pl.Quota, PluginQuota{Name: q.Name, DefaultLimit: q.DefaultLimit, Unit: q.Unit, Measured: q.Measured})
	}
	for _, k := range d.Objects {
		kind := PluginObjectKind{Name: k.Name, Disk: k.Disk, Holds: k.Holds}
		for _, c := range k.Charges {
			kind.Charges = append(kind.Charges, PluginCharge{Dimension: c.Dimension, Amount: c.Amount, Per: c.Per})
		}
		pl.Objects = append(pl.Objects, kind)
	}
	return pl
}

// The tag plugin's 3 operations are all member tools, charged 1 tag each
// against a default limit of 8.
func TestTheTagPluginDeclaresTheTagTools(t *testing.T) {
	pl := tagPluginInfo()
	if len(pl.Operations) != 3 {
		t.Fatalf("operations: %+v", pl.Operations)
	}
	for _, op := range pl.Operations {
		for _, p := range []string{pluginSchemaProblem(op), pluginPowerProblem(op), pluginObjectProblem(pl, op)} {
			if p != "" {
				t.Errorf("%s: %s", op.Name, p)
			}
		}
		if !op.Member || op.Toolset != "machines" {
			t.Errorf("%s: member %v, toolset %q", op.Name, op.Member, op.Toolset)
		}
	}
	if len(pl.Quota) != 1 || pl.Quota[0].Name != "tags" || pl.Quota[0].DefaultLimit != 8 {
		t.Errorf("quota: %+v", pl.Quota)
	}
	if _, ok := DefaultQuota["tags"]; ok {
		t.Error("carrel counts tags itself")
	}
	if len(pl.Objects) != 1 || pl.Objects[0].Name != "tag" || len(pl.Objects[0].Holds) != 0 || pl.Objects[0].Disk ||
		len(pl.Objects[0].Charges) != 1 || pl.Objects[0].Charges[0] != (PluginCharge{Dimension: "tags", Amount: 1}) {
		t.Errorf("objects: %+v", pl.Objects)
	}
	p, b := fixture(t)
	withPlugin(t, p, b)
	reportPlugins(p, []PluginInfo{pl})
	tools, left := p.pluginRegistry()
	for _, name := range []string{"tag_add", "tag_remove", "tag_list"} {
		if tools[name] == nil {
			t.Errorf("%s: left out, %q", name, left[name])
		}
	}
}
