package bmc

import (
	"fmt"
	"sort"
	"strings"
)

type (
	// Rule tells what the BMC may do with a property of the node.
	Rule string

	// Change is a property of the node the BMC sets.
	Change struct {
		Field string
		From  string
		To    string
	}
)

const (
	// RuleOwned: the BMC is the source of the property, it sets it when its
	// value differs. The agent never writes these.
	RuleOwned Rule = "owned"
	// RuleFill: the BMC sets the property only when the node has no value,
	// the agent or an operator being the source.
	RuleFill Rule = "fill"
	// RuleOff: the BMC never sets the property.
	RuleOff Rule = "off"
)

// DefaultRules are the rules of the properties: the BMC owns those the agent
// never writes, and fills the others. The agent writes serial, model,
// manufacturer, bios_version, sp_version and enclosure at each inventory push,
// and the loc_* properties when its configuration declares them.
var DefaultRules = map[string]Rule{
	FieldPowerSupplyNb: RuleOwned,
	FieldEnclosureSlot: RuleOwned,
	FieldAssetName:     RuleOwned,
	FieldEnclosure:     RuleFill,
	FieldSerial:        RuleFill,
	FieldModel:         RuleFill,
	FieldManufacturer:  RuleFill,
	FieldBiosVersion:   RuleFill,
	FieldSPVersion:     RuleFill,
	FieldLocCountry:    RuleFill,
	FieldLocCity:       RuleFill,
	FieldLocAddr:       RuleFill,
	FieldLocZip:        RuleFill,
	FieldLocBuilding:   RuleFill,
	FieldLocFloor:      RuleFill,
	FieldLocRoom:       RuleFill,
	FieldLocRack:       RuleFill,
}

// NodeProps are the properties of the node the rules read.
func NodeProps() []string {
	l := []string{"node_id", "nodename"}
	for f := range DefaultRules {
		l = append(l, f)
	}
	sort.Strings(l[2:])
	return l
}

// Rules returns the default rules overridden by the configured ones.
func Rules(overrides map[string]Rule) (map[string]Rule, error) {
	rules := make(map[string]Rule, len(DefaultRules))
	for f, r := range DefaultRules {
		rules[f] = r
	}
	for f, r := range overrides {
		if _, ok := DefaultRules[f]; !ok {
			return nil, fmt.Errorf("fields: unknown property %q", f)
		}
		switch r {
		case RuleOwned, RuleFill, RuleOff:
			rules[f] = r
		default:
			return nil, fmt.Errorf("fields: %s: unknown rule %q (owned, fill or off)", f, r)
		}
	}
	return rules, nil
}

// nodeValue is the property of a node as text, "" for none.
func nodeValue(node map[string]any, field string) string {
	switch v := node[field].(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(v)
	case float64:
		if v == 0 {
			return ""
		}
		return fmt.Sprintf("%d", int64(v))
	default:
		return fmt.Sprint(v)
	}
}

// Plan returns the changes the rules make of the inventory to the node, in the
// order of the property names.
func Plan(node map[string]any, inv *Inventory, rules map[string]Rule) []Change {
	var changes []Change
	for field, to := range inv.Fields {
		from := nodeValue(node, field)
		switch rules[field] {
		case RuleOwned:
			if from == to {
				continue
			}
		case RuleFill:
			if from != "" {
				continue
			}
		default:
			continue
		}
		changes = append(changes, Change{Field: field, From: from, To: to})
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Field < changes[j].Field })
	return changes
}
