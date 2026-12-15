package worker

import (
	"fmt"
	"strings"
	"time"

	"github.com/opensvc/oc3/cdb"
)

type (
	daemonDataV3 struct {
		data    data
		cluster data
	}
)

// dataCompat returns the data format level of the dataset, the data_compat
// of the agent of the node posting it, daemon.nodename: the node writes the
// whole dataset in the format of its level, the data of the peers included,
// whatever the level of their agents. An agent saying none is of the level 1,
// before om3 put the agent of a node in cluster.node.<node>.agent.
func (d *daemonDataV3) dataCompat() int {
	nodename, _ := mapToA(d.data, "", "data", "daemon", "nodename").(string)
	return mapToInt(d.cluster, 1, "node", nodename, "agent", "data_compat")
}

// resourceKey returns the key of the resources of an instance config, an
// instance status or an encap status: om3 names the maps of its dataset in
// the singular from the data level 2.
func (d *daemonDataV3) resourceKey() string {
	if d.dataCompat() >= 2 {
		return "resource"
	}
	return "resources"
}

// peerKey returns the key of the peers of a heartbeat stream status: om3
// names the maps of its dataset in the singular from the data level 2.
func (d *daemonDataV3) peerKey() string {
	if d.dataCompat() >= 2 {
		return "peer"
	}
	return "peers"
}

func (d *daemonDataV3) objectNames() (l []string, err error) {
	var keys []string
	keys, err = d.cluster.getDictSubKeys("object")
	if err != nil {
		return
	}
	for _, s := range keys {
		if s == "cluster" {
			continue
		}
		l = append(l, s)
	}
	return
}

func (d *daemonDataV3) nodeNames() ([]string, error) {
	return d.cluster.getDictSubKeys("node")
}

func (d *daemonDataV3) clusterID() (s string, err error) {
	if i, ok := mapTo(d.cluster, "config", "id"); ok {
		if s, ok = i.(string); ok {
			return
		}
		err = fmt.Errorf("data v3 got unexpected cluster id type")
		return
	}
	err = fmt.Errorf("data v3 no such key: cluster.id")
	return
}

func (d *daemonDataV3) clusterName() (s string, err error) {
	if i, ok := mapTo(d.cluster, "config", "name"); ok {
		if s, ok = i.(string); ok {
			return
		}
		err = fmt.Errorf("data v3 got unexpected cluster name type")
		return
	}
	err = fmt.Errorf("data v3 no such key: cluster.name")
	return
}

func (d *daemonDataV3) nodeFrozen(nodename string) (string, error) {
	i, ok := mapTo(d.cluster, "node", nodename, "status", "frozen_at")
	if !ok {
		return "", fmt.Errorf("data v3 no such key: node.%s.status.frozen_at", nodename)
	} else {
		if v, ok := i.(string); ok {
			if frozenAt, err := time.Parse(time.RFC3339Nano, v); err != nil {
				return "", fmt.Errorf("data v3 got unexpected node frozen at time: %s frozen_at value %s",
					nodename, v)
			} else if frozenAt.After(time.Time{}) {
				return "T", nil
			} else {
				return "F", nil
			}
		} else {
			return "", fmt.Errorf("data v3 got unexpected node frozen at value: %s", nodename)
		}
	}
}

// nodeBootedAt returns the boot time of the node, the om3 node status
// booted_at, zero when the node did not report it.
func (d *daemonDataV3) nodeBootedAt(nodename string) (time.Time, error) {
	i, ok := mapTo(d.cluster, "node", nodename, "status", "booted_at")
	if !ok || i == nil {
		return time.Time{}, nil
	}
	v, ok := i.(string)
	if !ok {
		return time.Time{}, fmt.Errorf("data v3 got unexpected node booted at value: %s", nodename)
	}
	bootedAt, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}, fmt.Errorf("data v3 got unexpected node booted at time: %s booted_at value %s", nodename, v)
	}
	return bootedAt, nil
}

func (d *daemonDataV3) nodeHeartbeat(nodename string) ([]heartbeatData, error) {
	i, ok := mapTo(d.cluster, "node", nodename, "daemon", "heartbeat", "streams")
	if !ok {
		return nil, fmt.Errorf("data v3 no such key: node.%s.daemon.heartbeat.streams", nodename)
	}
	if i == nil {
		// no heartbeat streams
		return nil, nil
	}
	iL, ok := i.([]any)
	if !ok {
		return nil, fmt.Errorf("data v3 unexpected value for key node.%s.daemon.heartbeat.streams", nodename)
	}
	l := make([]heartbeatData, 0, len(iL))
	var nilMap map[string]any
	peerKey := d.peerKey()
	for _, v := range iL {
		stream, ok := v.(map[string]any)
		if !ok {
			continue
		}
		name := mapToS(stream, "", "id")
		if name == "" {
			return nil, fmt.Errorf("data v3 unexpected empty stream id for key node.%s.daemon.heartbeat.streams", nodename)
		}
		name = strings.TrimPrefix(name, "hb#")
		family := mapToS(stream, "", "type")
		state := mapToS(stream, "", "state")

		// Add entry for the node hb state itself regardless of its peers
		l = append(l, heartbeatData{
			DBHeartbeat: cdb.DBHeartbeat{
				NodeID: "",
				Driver: family,
				Name:   name,
				State:  state,
			},
			nodename: nodename,
		})

		if state != "running" {
			continue
		}
		for peer, i := range mapToMap(stream, nilMap, peerKey) {
			v, ok := i.(map[string]any)
			if !ok {
				continue
			}
			var beating int8
			if mapToBool(v, false, "is_beating") {
				beating = 1
			} else {
				beating = 2
			}
			lastBeating, _ := time.Parse(time.RFC3339Nano, mapToS(v, "", "last_beating_at"))
			l = append(l, heartbeatData{
				DBHeartbeat: cdb.DBHeartbeat{
					Driver:      family,
					Name:        name,
					State:       state,
					Beating:     beating,
					Desc:        mapToS(v, "", "desc"),
					LastBeating: lastBeating,
				},
				nodename:     nodename,
				peerNodename: peer,
			})
		}
	}
	return l, nil
}

func (d *daemonDataV3) appFromObjectName(objectName string, nodes ...string) string {
	for _, nodename := range nodes {
		if a, ok := mapTo(d.cluster, "node", nodename, "instance", objectName, "config", "app"); ok {
			if app, ok := a.(string); ok {
				return app
			}
		}
	}
	return ""
}

func (d *daemonDataV3) objectStatus(objectName string) *cdb.DBObjStatus {
	if i, ok := mapTo(d.cluster, "object", objectName); ok && i != nil {
		if o, ok := i.(map[string]any); ok {
			oStatus := &cdb.DBObjStatus{
				AvailStatus:   "n/a",
				OverallStatus: "n/a",
				Placement:     "n/a",
				Frozen:        "n/a",
				Provisioned:   "n/a",
			}
			if s, ok := o["avail"].(string); ok {
				oStatus.AvailStatus = s
			}
			if s, ok := o["overall"].(string); ok {
				oStatus.OverallStatus = s
			}
			if s, ok := o["placement_state"].(string); ok {
				oStatus.Placement = s
			}
			if s, ok := o["frozen"].(string); ok {
				oStatus.Frozen = s
			}
			if prov, ok := o["provisioned"].(string); ok {
				if prov == "true" {
					oStatus.Provisioned = "True"
				} else {
					oStatus.Provisioned = "False"
				}
			}
			return oStatus
		}
	}
	return nil
}

func (d *daemonDataV3) InstanceStatus(objectName string, nodename string) *instanceData {
	var config, monitor, status, nilMap map[string]any
	if i, ok := mapTo(d.cluster, "node", nodename, "instance", objectName, "status"); !ok {
		return nil
	} else if status, ok = i.(map[string]any); !ok {
		return nil
	}

	if i, ok := mapTo(d.cluster, "node", nodename, "instance", objectName, "monitor"); !ok {
		return nil
	} else if monitor, ok = i.(map[string]any); !ok {
		return nil
	}

	if i, ok := mapTo(d.cluster, "node", nodename, "instance", objectName, "config"); !ok {
		return nil
	} else if config, ok = i.(map[string]any); !ok {
		return nil
	}

	resourceKey := d.resourceKey()
	instanceStatus := &instanceData{
		DBInstanceStatus:  cdb.DBInstanceStatus{},
		resourceMonitored: make(map[string]bool),
		resourceKey:       resourceKey,
	}

	instanceStatus.MonAvailStatus = mapToS(status, "", "avail")

	instanceStatus.MonOverallStatus = mapToS(status, "", "overall")

	// TODO: verify v3 encap
	instanceStatus.encap = mapToMap(status, nilMap, "encap")

	instanceStatus.resources = mapToMap(status, nilMap, resourceKey)

	if frozenAt, _ := time.Parse(time.RFC3339Nano, status["frozen_at"].(string)); frozenAt.After(time.Time{}) {
		instanceStatus.MonFrozen = 1
		instanceStatus.MonFrozenAt = frozenAt
	}

	// TODO: verify defaults
	instanceStatus.MonSmonStatus = mapToS(monitor, "", "state")
	instanceStatus.MonSmonGlobalExpect = mapToS(monitor, "", "global_expect")

	// om3 posts status_group since v3.0.0-rc81, compute it from the
	// resources for the agents before.
	statusGroup := instanceStatusGroups(status, instanceStatus.resources)
	instanceStatus.MonIpStatus = statusGroup["ip"]
	instanceStatus.MonDiskStatus = statusGroup["disk"]
	instanceStatus.MonFsStatus = statusGroup["fs"]
	instanceStatus.MonShareStatus = statusGroup["share"]
	instanceStatus.MonContainerStatus = statusGroup["container"]
	instanceStatus.MonAppStatus = statusGroup["app"]
	instanceStatus.MonSyncStatus = statusGroup["sync"]

	configResources := mapToMap(config, nilMap, resourceKey)
	for rid := range instanceStatus.resources {
		instanceStatus.resourceMonitored[rid] = mapToBool(configResources, false, rid, "is_monitored")
	}

	return instanceStatus
}
