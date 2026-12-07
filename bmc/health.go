package bmc

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// The health of a component, as Redfish tells it.
const (
	HealthOK       = "OK"
	HealthWarning  = "Warning"
	HealthCritical = "Critical"
)

// The kinds of component whose health is read.
const (
	KindSystem            = "system"
	KindProcessor         = "processor"
	KindMemory            = "memory"
	KindStorage           = "storage"
	KindStorageController = "storage_controller"
	KindDrive             = "drive"
	KindChassis           = "chassis"
	KindPowerSupply       = "power_supply"
	KindFan               = "fan"
	KindTemperature       = "temperature"
)

type (
	// Component is a part of the server and its health.
	Component struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
		// Path is the Redfish resource of the component, with the member id
		// of a component listed inside another resource (a power supply of
		// the Power resource): its identity.
		Path   string `json:"path"`
		Health string `json:"health"`
		State  string `json:"state"`
	}

	// Health is the health of the components of a server, the worst first.
	Health struct {
		// Rollup is the worst health of the components: OK, Warning or
		// Critical.
		Rollup     string      `json:"rollup"`
		Components []Component `json:"components"`
	}

	redfishHealthStatus struct {
		State        string `json:"State"`
		Health       string `json:"Health"`
		HealthRollup string `json:"HealthRollup"`
	}

	redfishMember struct {
		ODataID  string              `json:"@odata.id"`
		MemberID string              `json:"MemberId"`
		Name     string              `json:"Name"`
		Status   redfishHealthStatus `json:"Status"`
	}

	healthReader struct {
		c *RedfishClient
		h *Health
	}
)

// healthRank orders the health values, the worst the highest.
func healthRank(h string) int {
	switch h {
	case HealthCritical:
		return 2
	case HealthWarning:
		return 1
	default:
		return 0
	}
}

// degraded returns whether a status tells of a problem below it, or does not
// tell: the members of a collection are read then.
func degraded(s redfishHealthStatus) bool {
	h := s.HealthRollup
	if h == "" {
		h = s.Health
	}
	return h != HealthOK
}

// CollectHealth reads the health of the components of the first system of
// the Redfish service and of its chassis: processors, memory, storage
// (controllers, drives), power supplies, fans, temperatures. The members of
// the processors, the memory and a storage are read only when their summary
// is not OK, which keeps a server in good health at a few requests.
func CollectHealth(ctx context.Context, c *RedfishClient) (*Health, error) {
	var root struct {
		Systems odataID `json:"Systems"`
	}
	if err := c.Get(ctx, "/redfish/v1/", &root); err != nil {
		return nil, err
	}
	if root.Systems.ID == "" {
		return nil, fmt.Errorf("the Redfish service has no Systems")
	}
	systems, err := c.members(ctx, root.Systems.ID)
	if err != nil {
		return nil, err
	}
	if len(systems) == 0 {
		return nil, fmt.Errorf("the Redfish service has no system")
	}
	var sys struct {
		Name             string              `json:"Name"`
		Status           redfishHealthStatus `json:"Status"`
		ProcessorSummary struct {
			Status redfishHealthStatus `json:"Status"`
		} `json:"ProcessorSummary"`
		MemorySummary struct {
			Status redfishHealthStatus `json:"Status"`
		} `json:"MemorySummary"`
		Processors    odataID `json:"Processors"`
		Memory        odataID `json:"Memory"`
		Storage       odataID `json:"Storage"`
		SimpleStorage odataID `json:"SimpleStorage"`
		Links         struct {
			Chassis []odataID `json:"Chassis"`
		} `json:"Links"`
	}
	if err := c.Get(ctx, systems[0], &sys); err != nil {
		return nil, err
	}
	r := &healthReader{c: c, h: &Health{Components: []Component{}}}
	r.add(KindSystem, sys.Name, systems[0], sys.Status)
	parts := []func() error{}
	if sys.Processors.ID != "" && degraded(sys.ProcessorSummary.Status) {
		parts = append(parts, func() error { return r.collection(ctx, KindProcessor, sys.Processors.ID) })
	}
	if sys.Memory.ID != "" && degraded(sys.MemorySummary.Status) {
		parts = append(parts, func() error { return r.collection(ctx, KindMemory, sys.Memory.ID) })
	}
	if sys.Storage.ID != "" {
		parts = append(parts, func() error { return r.storage(ctx, sys.Storage.ID) })
	}
	if sys.SimpleStorage.ID != "" {
		parts = append(parts, func() error { return r.simpleStorage(ctx, sys.SimpleStorage.ID) })
	}
	for _, ch := range sys.Links.Chassis {
		parts = append(parts, func() error { return r.chassis(ctx, ch.ID) })
	}
	// A BMC may link a resource it does not serve: that part is left out,
	// not the health of the others. Any other failure fails the read.
	for _, part := range parts {
		if err := part(); err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
	}
	return r.done(), nil
}

// add records a component, unless absent or of no health told. A component
// without name is named after the last segment of its path, PSU.Slot.1 say.
func (r *healthReader) add(kind, name, path string, s redfishHealthStatus) {
	if s.State == "Absent" || s.Health == "" {
		return
	}
	if name == "" {
		name = path[strings.LastIndexAny(strings.TrimRight(path, "/"), "/#")+1:]
		name = strings.TrimRight(name, "/")
	}
	r.h.Components = append(r.h.Components, Component{Kind: kind, Name: name, Path: path, Health: s.Health, State: s.State})
}

// addMember records a component listed inside the resource at path.
func (r *healthReader) addMember(kind, path string, m redfishMember) {
	id := m.ODataID
	if id == "" {
		id = path + "#" + m.MemberID
	}
	name := m.Name
	if name == "" {
		name = m.MemberID
	}
	r.add(kind, name, id, m.Status)
}

// collection records the members of the collection at path.
func (r *healthReader) collection(ctx context.Context, kind, path string) error {
	ids, err := r.c.members(ctx, path)
	if err != nil {
		return err
	}
	for _, id := range ids {
		var m redfishMember
		if err := r.c.Get(ctx, id, &m); err != nil {
			return err
		}
		r.add(kind, m.Name, id, m.Status)
	}
	return nil
}

// storage records the storage subsystems, their controllers, and their drives
// when the storage is not OK.
func (r *healthReader) storage(ctx context.Context, path string) error {
	ids, err := r.c.members(ctx, path)
	if err != nil {
		return err
	}
	for _, id := range ids {
		var st struct {
			Name               string              `json:"Name"`
			Status             redfishHealthStatus `json:"Status"`
			StorageControllers []redfishMember     `json:"StorageControllers"`
			Drives             []odataID           `json:"Drives"`
		}
		if err := r.c.Get(ctx, id, &st); err != nil {
			return err
		}
		r.add(KindStorage, st.Name, id, st.Status)
		for _, ctl := range st.StorageControllers {
			r.addMember(KindStorageController, id, ctl)
		}
		if !degraded(st.Status) {
			continue
		}
		for _, d := range st.Drives {
			var m redfishMember
			if err := r.c.Get(ctx, d.ID, &m); err != nil {
				return err
			}
			r.add(KindDrive, m.Name, d.ID, m.Status)
		}
	}
	return nil
}

// simpleStorage records the devices of the simple storage controllers.
func (r *healthReader) simpleStorage(ctx context.Context, path string) error {
	ids, err := r.c.members(ctx, path)
	if err != nil {
		return err
	}
	for _, id := range ids {
		var st struct {
			Name    string              `json:"Name"`
			Status  redfishHealthStatus `json:"Status"`
			Devices []redfishMember     `json:"Devices"`
		}
		if err := r.c.Get(ctx, id, &st); err != nil {
			return err
		}
		r.add(KindStorageController, st.Name, id, st.Status)
		for i, d := range st.Devices {
			if d.MemberID == "" {
				d.MemberID = fmt.Sprint(i)
			}
			r.addMember(KindDrive, id, d)
		}
	}
	return nil
}

// chassis records the chassis, its power supplies, fans and temperatures,
// from the Power and Thermal resources, or the PowerSubsystem and
// ThermalSubsystem of the services without them.
func (r *healthReader) chassis(ctx context.Context, path string) error {
	var ch struct {
		Name             string              `json:"Name"`
		Status           redfishHealthStatus `json:"Status"`
		Power            odataID             `json:"Power"`
		Thermal          odataID             `json:"Thermal"`
		PowerSubsystem   odataID             `json:"PowerSubsystem"`
		ThermalSubsystem odataID             `json:"ThermalSubsystem"`
	}
	if err := r.c.Get(ctx, path, &ch); err != nil {
		return err
	}
	r.add(KindChassis, ch.Name, path, ch.Status)
	switch {
	case ch.Power.ID != "":
		var p struct {
			PowerSupplies []redfishMember `json:"PowerSupplies"`
		}
		if err := r.c.Get(ctx, ch.Power.ID, &p); err != nil {
			return err
		}
		for _, m := range p.PowerSupplies {
			r.addMember(KindPowerSupply, ch.Power.ID, m)
		}
	case ch.PowerSubsystem.ID != "":
		var ps struct {
			PowerSupplies odataID `json:"PowerSupplies"`
		}
		if err := r.c.Get(ctx, ch.PowerSubsystem.ID, &ps); err != nil {
			return err
		}
		if ps.PowerSupplies.ID != "" {
			if err := r.collection(ctx, KindPowerSupply, ps.PowerSupplies.ID); err != nil {
				return err
			}
		}
	}
	switch {
	case ch.Thermal.ID != "":
		var t struct {
			Fans         []redfishMember `json:"Fans"`
			Temperatures []redfishMember `json:"Temperatures"`
		}
		if err := r.c.Get(ctx, ch.Thermal.ID, &t); err != nil {
			return err
		}
		for _, m := range t.Fans {
			r.addMember(KindFan, ch.Thermal.ID, m)
		}
		for _, m := range t.Temperatures {
			r.addMember(KindTemperature, ch.Thermal.ID, m)
		}
	case ch.ThermalSubsystem.ID != "":
		var ts struct {
			Fans odataID `json:"Fans"`
		}
		if err := r.c.Get(ctx, ch.ThermalSubsystem.ID, &ts); err != nil {
			return err
		}
		if ts.Fans.ID != "" {
			if err := r.collection(ctx, KindFan, ts.Fans.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// done sorts the components, the worst first, and sets the rollup.
func (r *healthReader) done() *Health {
	l := r.h.Components
	sort.SliceStable(l, func(i, j int) bool {
		if a, b := healthRank(l[i].Health), healthRank(l[j].Health); a != b {
			return a > b
		}
		return l[i].Path < l[j].Path
	})
	r.h.Rollup = HealthOK
	if len(l) > 0 && healthRank(l[0].Health) > 0 {
		r.h.Rollup = l[0].Health
	}
	return r.h
}
