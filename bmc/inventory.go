package bmc

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

type (
	// Inventory is what a BMC tells of its server, normalized to the
	// properties of the nodes of the collector. An empty value is unknown.
	Inventory struct {
		// Serials are the identifiers the node may know its server by: the
		// service tag of a Dell (the SKU of its system) and the serial
		// number of the system.
		Serials  []string
		HostName string

		Fields map[string]string
	}

	redfishSystem struct {
		Manufacturer string `json:"Manufacturer"`
		Model        string `json:"Model"`
		SerialNumber string `json:"SerialNumber"`
		SKU          string `json:"SKU"`
		AssetTag     string `json:"AssetTag"`
		BiosVersion  string `json:"BiosVersion"`
		HostName     string `json:"HostName"`
		Links        struct {
			Chassis   []odataID `json:"Chassis"`
			ManagedBy []odataID `json:"ManagedBy"`
		} `json:"Links"`
	}

	redfishLocation struct {
		PostalAddress struct {
			Country     string `json:"Country"`
			City        string `json:"City"`
			Street      string `json:"Street"`
			HouseNumber any    `json:"HouseNumber"`
			PostalCode  string `json:"PostalCode"`
			Building    string `json:"Building"`
			Floor       string `json:"Floor"`
			Room        string `json:"Room"`
		} `json:"PostalAddress"`
		Placement struct {
			Row  string `json:"Row"`
			Rack string `json:"Rack"`
		} `json:"Placement"`
		PartLocation struct {
			ServiceLabel         string `json:"ServiceLabel"`
			LocationOrdinalValue *int   `json:"LocationOrdinalValue"`
		} `json:"PartLocation"`
	}

	redfishChassis struct {
		Name           string          `json:"Name"`
		Model          string          `json:"Model"`
		SerialNumber   string          `json:"SerialNumber"`
		Location       redfishLocation `json:"Location"`
		Power          odataID         `json:"Power"`
		PowerSubsystem odataID         `json:"PowerSubsystem"`
		Links          struct {
			ContainedBy odataID `json:"ContainedBy"`
		} `json:"Links"`
	}

	redfishStatus struct {
		State string `json:"State"`
	}

	redfishManager struct {
		FirmwareVersion string `json:"FirmwareVersion"`
		Links           struct {
			Oem struct {
				Dell struct {
					DellAttributes []odataID `json:"DellAttributes"`
				} `json:"Dell"`
			} `json:"Oem"`
		} `json:"Links"`
	}
)

// The node properties an inventory may give.
const (
	FieldSerial        = "serial"
	FieldModel         = "model"
	FieldManufacturer  = "manufacturer"
	FieldBiosVersion   = "bios_version"
	FieldSPVersion     = "sp_version"
	FieldAssetName     = "assetname"
	FieldPowerSupplyNb = "power_supply_nb"
	FieldEnclosure     = "enclosure"
	FieldEnclosureSlot = "enclosureslot"
	FieldLocCountry    = "loc_country"
	FieldLocCity       = "loc_city"
	FieldLocAddr       = "loc_addr"
	FieldLocZip        = "loc_zip"
	FieldLocBuilding   = "loc_building"
	FieldLocFloor      = "loc_floor"
	FieldLocRoom       = "loc_room"
	FieldLocRack       = "loc_rack"
)

// isDell returns whether the manufacturer is Dell, whose service tag, the
// serial the operating system reports, is the SKU of the Redfish system.
func isDell(manufacturer string) bool {
	return strings.Contains(strings.ToLower(manufacturer), "dell")
}

// Collect reads the inventory of the first system of the Redfish service:
// the system, its chassis (location, power supplies, enclosure of a blade),
// its manager (firmware), and the Dell server topology attributes.
func Collect(ctx context.Context, c *RedfishClient) (*Inventory, error) {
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
	var sys redfishSystem
	if err := c.Get(ctx, systems[0], &sys); err != nil {
		return nil, err
	}
	inv := &Inventory{HostName: sys.HostName, Fields: map[string]string{}}
	if isDell(sys.Manufacturer) && sys.SKU != "" {
		inv.Serials = append(inv.Serials, sys.SKU)
	}
	if sys.SerialNumber != "" {
		inv.Serials = append(inv.Serials, sys.SerialNumber)
	}
	if len(inv.Serials) > 0 {
		inv.Fields[FieldSerial] = inv.Serials[0]
	}
	inv.set(FieldModel, sys.Model)
	inv.set(FieldManufacturer, sys.Manufacturer)
	inv.set(FieldBiosVersion, sys.BiosVersion)
	inv.set(FieldAssetName, sys.AssetTag)

	if len(sys.Links.Chassis) > 0 {
		if err := inv.collectChassis(ctx, c, sys.Links.Chassis[0].ID); err != nil {
			return nil, err
		}
	}
	if len(sys.Links.ManagedBy) > 0 {
		if err := inv.collectManager(ctx, c, sys.Links.ManagedBy[0].ID); err != nil {
			return nil, err
		}
	}
	return inv, nil
}

func (inv *Inventory) set(field, value string) {
	if v := strings.TrimSpace(value); v != "" {
		inv.Fields[field] = v
	}
}

// collectChassis reads the location, the power supplies and the enclosure of
// the chassis of the system.
func (inv *Inventory) collectChassis(ctx context.Context, c *RedfishClient, path string) error {
	var ch redfishChassis
	if err := c.Get(ctx, path, &ch); err != nil {
		return err
	}
	loc := ch.Location
	inv.set(FieldLocCountry, loc.PostalAddress.Country)
	inv.set(FieldLocCity, loc.PostalAddress.City)
	inv.set(FieldLocZip, loc.PostalAddress.PostalCode)
	inv.set(FieldLocBuilding, loc.PostalAddress.Building)
	inv.set(FieldLocFloor, loc.PostalAddress.Floor)
	inv.set(FieldLocRoom, loc.PostalAddress.Room)
	inv.set(FieldLocRack, loc.Placement.Rack)
	addr := loc.PostalAddress.Street
	if n := houseNumber(loc.PostalAddress.HouseNumber); n != "" && addr != "" {
		addr = n + " " + addr
	}
	inv.set(FieldLocAddr, addr)

	if ch.Links.ContainedBy.ID != "" {
		// a blade: its enclosure, and its slot in it
		var enc redfishChassis
		if err := c.Get(ctx, ch.Links.ContainedBy.ID, &enc); err != nil {
			return err
		}
		inv.set(FieldEnclosure, enc.Name)
		slot := loc.PartLocation.ServiceLabel
		if slot == "" && loc.PartLocation.LocationOrdinalValue != nil {
			slot = strconv.Itoa(*loc.PartLocation.LocationOrdinalValue)
		}
		inv.set(FieldEnclosureSlot, slot)
	}

	n, err := inv.powerSupplies(ctx, c, ch)
	if err != nil {
		return err
	}
	if n > 0 {
		inv.Fields[FieldPowerSupplyNb] = strconv.Itoa(n)
	}
	return nil
}

func houseNumber(v any) string {
	switch n := v.(type) {
	case float64:
		return strconv.Itoa(int(n))
	case string:
		return strings.TrimSpace(n)
	default:
		return ""
	}
}

// powerSupplies counts the power supplies present in the chassis, from the
// PowerSubsystem of the recent services, or else the Power resource.
func (inv *Inventory) powerSupplies(ctx context.Context, c *RedfishClient, ch redfishChassis) (int, error) {
	present := func(s redfishStatus) bool { return s.State != "Absent" }
	if ch.PowerSubsystem.ID != "" {
		var ps struct {
			PowerSupplies odataID `json:"PowerSupplies"`
		}
		if err := c.Get(ctx, ch.PowerSubsystem.ID, &ps); err != nil {
			return 0, err
		}
		if ps.PowerSupplies.ID != "" {
			ids, err := c.members(ctx, ps.PowerSupplies.ID)
			if err != nil {
				return 0, err
			}
			n := 0
			for _, id := range ids {
				var unit struct {
					Status redfishStatus `json:"Status"`
				}
				if err := c.Get(ctx, id, &unit); err != nil {
					return 0, err
				}
				if present(unit.Status) {
					n++
				}
			}
			return n, nil
		}
	}
	if ch.Power.ID != "" {
		var p struct {
			PowerSupplies []struct {
				Status redfishStatus `json:"Status"`
			} `json:"PowerSupplies"`
		}
		if err := c.Get(ctx, ch.Power.ID, &p); err != nil {
			return 0, err
		}
		n := 0
		for _, unit := range p.PowerSupplies {
			if present(unit.Status) {
				n++
			}
		}
		return n, nil
	}
	return 0, nil
}

// collectManager reads the firmware of the BMC and, on a Dell, the server
// topology attributes: the data center, the room and the rack an operator set
// in the iDRAC.
func (inv *Inventory) collectManager(ctx context.Context, c *RedfishClient, path string) error {
	var m redfishManager
	if err := c.Get(ctx, path, &m); err != nil {
		return err
	}
	inv.set(FieldSPVersion, m.FirmwareVersion)
	for _, link := range m.Links.Oem.Dell.DellAttributes {
		if !strings.HasSuffix(strings.TrimRight(link.ID, "/"), "/System.Embedded.1") {
			continue
		}
		var attrs struct {
			Attributes map[string]any `json:"Attributes"`
		}
		if err := c.Get(ctx, link.ID, &attrs); err != nil {
			return err
		}
		str := func(k string) string {
			s, _ := attrs.Attributes[k].(string)
			return s
		}
		// the topology set in the iDRAC fills what the chassis location left
		for field, key := range map[string]string{
			FieldLocBuilding: "ServerTopology.1.DataCenterName",
			FieldLocRoom:     "ServerTopology.1.RoomName",
			FieldLocRack:     "ServerTopology.1.RackName",
		} {
			if _, ok := inv.Fields[field]; !ok {
				inv.set(field, str(key))
			}
		}
	}
	return nil
}
