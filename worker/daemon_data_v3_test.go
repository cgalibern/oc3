package worker

import (
	"testing"
	"time"
)

// v3DataLevels names the maps of the om3 daemon status the worker reads at
// each data level, the data level 2 naming them in the singular, and the
// agent of the posting node says the level of its dataset: none at the level
// 1, before om3 said the agent of a node.
var v3DataLevels = []struct {
	name     string
	agent    map[string]any
	resource string
	peer     string
}{
	{name: "level 1", resource: "resources", peer: "peers"},
	{name: "level 2", agent: map[string]any{"version": "v3.1.0", "data_compat": float64(2)}, resource: "resource", peer: "peer"},
}

// v3Data returns the daemon status posted by the node n1 of the agent agent:
// the dataset of v3Cluster, and n1 naming itself in daemon.nodename.
func v3Data(agent map[string]any, resource, peer string) *daemonDataV3 {
	cluster := v3Cluster(resource, peer)
	if agent != nil {
		cluster["node"].(map[string]any)["n1"].(map[string]any)["agent"] = agent
	}
	return &daemonDataV3{
		data: map[string]any{
			"version": "3.0.0",
			"data":    map[string]any{"cluster": cluster, "daemon": map[string]any{"nodename": "n1"}},
		},
		cluster: cluster,
	}
}

// v3Cluster returns the cluster dataset of a node n1 running an instance of
// svc1, an ip and a container holding a fs, beating with n2, its maps of
// resources and of peers named resource and peer.
func v3Cluster(resource, peer string) map[string]any {
	return map[string]any{
		"node": map[string]any{
			"n1": map[string]any{
				"daemon": map[string]any{
					"heartbeat": map[string]any{
						"streams": []any{
							map[string]any{
								"id": "hb#1.rx", "type": "unicast", "state": "running",
								peer: map[string]any{
									"n2": map[string]any{
										"desc": "rx n2", "is_beating": true,
										"last_beating_at": "2026-12-08T16:00:00.5+01:00",
									},
								},
							},
						},
					},
				},
				"instance": map[string]any{
					"svc1": map[string]any{
						"config": map[string]any{
							resource: map[string]any{
								"ip#1":        map[string]any{"is_monitored": true},
								"container#1": map[string]any{"is_monitored": false},
							},
						},
						"monitor": map[string]any{"state": "idle", "global_expect": "none"},
						"status": map[string]any{
							"avail": "up", "overall": "up", "frozen_at": "0001-01-01T00:00:00Z",
							resource: map[string]any{
								"ip#1":        map[string]any{"status": "up", "type": "ip.host", "label": "10.0.0.1"},
								"container#1": map[string]any{"status": "up", "type": "container.kvm", "label": "vm1"},
							},
							"encap": map[string]any{
								"container#1": map[string]any{
									"hostname": "vm1", "avail": "up", "overall": "up",
									resource: map[string]any{
										"fs#1": map[string]any{"status": "up", "type": "fs.ext4", "label": "/srv"},
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

// The worker reads the resources of an instance, of its encap and its
// heartbeat peers under their names at the data level of the dataset.
func TestDaemonDataV3DataLevels(t *testing.T) {
	for _, lv := range v3DataLevels {
		t.Run(lv.name, func(t *testing.T) {
			d := v3Data(lv.agent, lv.resource, lv.peer)

			i := d.InstanceStatus("svc1", "n1")
			if i == nil {
				t.Fatal("no instance status")
			}
			if len(i.resources) != 2 {
				t.Errorf("got %d resources, want 2", len(i.resources))
			}
			if i.MonIpStatus != "up" || i.MonContainerStatus != "up" {
				t.Errorf("got ip %q container %q, want up", i.MonIpStatus, i.MonContainerStatus)
			}
			if !i.resourceMonitored["ip#1"] || i.resourceMonitored["container#1"] {
				t.Errorf("got monitored %v, want ip#1 alone", i.resourceMonitored)
			}

			got := map[string]string{}
			for _, r := range i.InstanceResources() {
				got[r.RID] = r.VmName
			}
			want := map[string]string{"ip#1": "", "container#1": "", "fs#1": "vm1"}
			if len(got) != len(want) {
				t.Errorf("got resources %v, want %v", got, want)
			}
			for rid, vmName := range want {
				if v, ok := got[rid]; !ok || v != vmName {
					t.Errorf("resource %s: got vm %q (%v), want %q", rid, v, ok, vmName)
				}
			}

			c := i.Container("container#1")
			if _, ok := c.resources["fs#1"]; !ok || len(c.resources) != 1 {
				t.Errorf("container: got resources %v, want fs#1", c.resources)
			}

			hbs, err := d.nodeHeartbeat("n1")
			if err != nil {
				t.Fatal(err)
			}
			var peers int
			for _, hb := range hbs {
				if hb.peerNodename == "" {
					continue
				}
				peers++
				if hb.peerNodename != "n2" || hb.Beating != 1 || hb.Desc != "rx n2" {
					t.Errorf("got peer %+v, want n2 beating", hb)
				}
				if want := time.Date(2026, 12, 8, 15, 0, 0, 5e8, time.UTC); !hb.LastBeating.Equal(want) {
					t.Errorf("got last beating %s, want %s", hb.LastBeating, want)
				}
			}
			if peers != 1 {
				t.Errorf("got %d peers, want 1", peers)
			}
		})
	}
}

// The data level of a dataset is the one of the node posting it: a node of
// the level 2 writes the data it last applied of a peer of the level 1, whose
// data it now ignores, in the format of the level 2.
func TestDaemonDataV3DataCompatOfThePoster(t *testing.T) {
	d := v3Data(map[string]any{"data_compat": float64(2)}, "resource", "peer")
	d.cluster["node"].(map[string]any)["n2"] = map[string]any{"agent": map[string]any{"data_compat": float64(1)}}
	if got := d.dataCompat(); got != 2 {
		t.Errorf("got level %d, want 2", got)
	}
	if i := d.InstanceStatus("svc1", "n1"); i == nil || len(i.resources) != 2 {
		t.Errorf("got %+v, want 2 resources", i)
	}

	// The level 1 names are not read at the level 2, nor the reverse.
	for _, c := range []struct {
		name     string
		agent    map[string]any
		resource string
	}{
		{name: "level 2 dataset of level 1 names", agent: map[string]any{"data_compat": float64(2)}, resource: "resources"},
		{name: "level 1 dataset of level 2 names", resource: "resource"},
	} {
		if i := v3Data(c.agent, c.resource, "peer").InstanceStatus("svc1", "n1"); i == nil || len(i.resources) != 0 {
			t.Errorf("%s: got %+v, want no resource", c.name, i)
		}
	}

	// A dataset not naming its poster is of the level 1.
	d = v3Data(map[string]any{"data_compat": float64(2)}, "resource", "peer")
	delete(d.data["data"].(map[string]any), "daemon")
	if got := d.dataCompat(); got != 1 {
		t.Errorf("no poster: got level %d, want 1", got)
	}
}
