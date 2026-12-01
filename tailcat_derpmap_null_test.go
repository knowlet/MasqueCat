// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailcat

import (
	"context"
	"encoding/json"
	"testing"

	"tailscale.com/tailcfg"
)

func TestExpandSkipsNullDERPRegions(t *testing.T) {
	var dm tailcfg.DERPMap
	if err := json.Unmarshal([]byte(`{"Regions":{"1":null}}`), &dm); err != nil {
		t.Fatal(err)
	}
	ci := &ConnInfo{RegionID: 1}
	if err := ci.Expand(context.Background(), &dm); err == nil {
		t.Fatal("Expand with a null region: got nil error, want rejection")
	}
	if dm.Regions[1] != nil {
		t.Fatal("Expand modified the caller's DERP map")
	}
}

func TestExpandFiltersNullNodesWithoutMutatingRegion(t *testing.T) {
	node := &tailcfg.DERPNode{Name: "unit", RegionID: 1, HostName: "relay.example.invalid"}
	original := &tailcfg.DERPRegion{RegionID: 1, RegionCode: "unit", Nodes: []*tailcfg.DERPNode{nil, node}}
	dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: original}}
	ci := &ConnInfo{RegionID: 1}
	if err := ci.Expand(t.Context(), dm); err != nil {
		t.Fatal(err)
	}
	if len(ci.Region) != 1 || ci.Region[0] == original || ci.Region[0].RegionCode != "unit" ||
		len(ci.Region[0].Nodes) != 1 || ci.Region[0].Nodes[0] != node {
		t.Fatalf("unexpected expanded region %+v", ci.Region)
	}
	if len(original.Nodes) != 2 || original.Nodes[0] != nil || original.Nodes[1] != node {
		t.Fatal("Expand changed the caller's original node list")
	}
}
