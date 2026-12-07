package bmc

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"
)

// The logs of events read: the Integrated Management Log of the HPE iLO,
// the System Event Log of the Dell iDRAC (and of the BMC naming theirs so).
// The other logs of the BMC, their own events (sign-ins, configuration), are
// not read: they would drown the hardware events.
const (
	LogIML = "iml"
	LogSEL = "sel"
)

const (
	// eventsMaxPages are the pages of entries of a log read at most at each
	// read: a log listing the oldest first is read to its end.
	eventsMaxPages = 20
	// eventsMaxEntries are the entries of a log kept at most at each read,
	// the newest.
	eventsMaxEntries = 500
	// eventsMaxFetches are the entries read one by one at most at each read,
	// from a BMC listing their links only.
	eventsMaxFetches = 200
)

type (
	// Event is an entry of a log of events of a BMC.
	Event struct {
		// Log is the log of the entry, LogIML or LogSEL.
		Log string `json:"log"`
		// EntryID is the id of the entry in its log; with Created, its
		// identity: a log cleared numbers its entries again.
		EntryID string    `json:"entry_id"`
		Created time.Time `json:"created"`
		// Severity is OK, Warning or Critical.
		Severity  string `json:"severity"`
		MessageID string `json:"message_id"`
		Message   string `json:"message"`
		// Sensor is the type of the sensor of a SEL entry, the class of an
		// IML one.
		Sensor string `json:"sensor"`
		// Repaired tells an IML entry marked repaired.
		Repaired bool `json:"repaired"`
	}

	// EventLog is a log of events of a BMC: its name and the link of its
	// entries.
	EventLog struct {
		Log     string
		Entries string
	}

	redfishLogEntry struct {
		ODataID   string `json:"@odata.id"`
		ID        string `json:"Id"`
		Created   string `json:"Created"`
		Severity  string `json:"Severity"`
		Message   string `json:"Message"`
		MessageID string `json:"MessageId"`
		Sensor    string `json:"SensorType"`
		EntryType string `json:"EntryType"`
		Oem       struct {
			Hpe struct {
				Class            any    `json:"Class"`
				ClassDescription string `json:"ClassDescription"`
				Repaired         bool   `json:"Repaired"`
			} `json:"Hpe"`
		} `json:"Oem"`
	}
)

// logName returns the name of a log of events read, "" for a log not read.
func logName(id string) string {
	switch strings.ToLower(id) {
	case LogIML:
		return LogIML
	case LogSEL:
		return LogSEL
	}
	return ""
}

// EventLogs returns the logs of events of the first system and the first
// manager of the Redfish service: the IML of an iLO, the SEL of an iDRAC.
func EventLogs(ctx context.Context, c *RedfishClient) ([]EventLog, error) {
	var root struct {
		Systems  odataID `json:"Systems"`
		Managers odataID `json:"Managers"`
	}
	if err := c.Get(ctx, "/redfish/v1/", &root); err != nil {
		return nil, err
	}
	var logs []EventLog
	seen := map[string]bool{}
	for _, col := range []string{root.Systems.ID, root.Managers.ID} {
		if col == "" {
			continue
		}
		members, err := c.members(ctx, col)
		if err != nil {
			return nil, err
		}
		if len(members) == 0 {
			continue
		}
		var res struct {
			LogServices odataID `json:"LogServices"`
		}
		if err := c.Get(ctx, members[0], &res); err != nil {
			return nil, err
		}
		if res.LogServices.ID == "" {
			continue
		}
		services, err := c.members(ctx, res.LogServices.ID)
		if errors.Is(err, ErrNotFound) {
			continue
		} else if err != nil {
			return nil, err
		}
		for _, path := range services {
			// the id of a log service is the last element of its path:
			// read the ones named so only
			trimmed := strings.TrimRight(path, "/")
			name := logName(trimmed[strings.LastIndex(trimmed, "/")+1:])
			if name == "" || seen[name] {
				continue
			}
			var svc struct {
				ID      string  `json:"Id"`
				Entries odataID `json:"Entries"`
			}
			if err := c.Get(ctx, path, &svc); err != nil {
				return nil, err
			}
			if logName(svc.ID) != name || svc.Entries.ID == "" {
				continue
			}
			seen[name] = true
			logs = append(logs, EventLog{Log: name, Entries: svc.Entries.ID})
		}
	}
	return logs, nil
}

// CollectEvents reads the entries of the logs of events of a BMC created
// since the time given for each log, the newest eventsMaxEntries a log at
// most. An entry created at the time given is read again: the collector
// keeps it once.
func CollectEvents(ctx context.Context, c *RedfishClient, since map[string]time.Time, defaultSince time.Time) ([]Event, error) {
	logs, err := EventLogs(ctx, c)
	if err != nil {
		return nil, err
	}
	events := []Event{}
	for _, l := range logs {
		from, ok := since[l.Log]
		if !ok {
			from = defaultSince
		}
		got, err := readLog(ctx, c, l, from)
		if err != nil {
			return nil, err
		}
		events = append(events, got...)
	}
	return events, nil
}

// readLog reads the entries of a log created since from. The entries are
// asked expanded; a BMC listing their links only has them read one by one,
// eventsMaxFetches at most. A log listing the newest first is read until an
// entry older than from.
func readLog(ctx context.Context, c *RedfishClient, l EventLog, from time.Time) ([]Event, error) {
	var events []Event
	fetches := 0
	next := l.Entries + "?$expand=.($levels=1)"
	for page := 0; next != "" && page < eventsMaxPages; page++ {
		var col struct {
			Members  []redfishLogEntry `json:"Members"`
			NextLink string            `json:"Members@odata.nextLink"`
		}
		err := c.Get(ctx, c.path(next), &col)
		if err != nil && page == 0 && !errors.Is(err, ErrUnauthorized) && !errors.Is(err, ErrNotFound) {
			// a BMC refusing the expansion: its entries listed as links
			err = c.Get(ctx, l.Entries, &col)
		}
		if err != nil {
			return nil, err
		}
		next = col.NextLink
		older := 0
		for _, m := range col.Members {
			if m.Created == "" && m.ODataID != "" {
				if fetches >= eventsMaxFetches {
					continue
				}
				fetches++
				if err := c.Get(ctx, m.ODataID, &m); err != nil {
					return nil, err
				}
			}
			e, ok := eventOf(l.Log, m)
			if !ok {
				continue
			}
			if e.Created.Before(from) {
				older++
				continue
			}
			events = append(events, e)
		}
		// a page of entries older than from, the log the newest first: the
		// next pages are older still
		if older > 0 && len(col.Members) > 0 && older == len(col.Members) && newestFirst(col.Members) {
			break
		}
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].Created.After(events[j].Created) })
	if len(events) > eventsMaxEntries {
		events = events[:eventsMaxEntries]
	}
	return events, nil
}

// newestFirst returns whether the entries of a page are listed the newest
// first, as the iDRAC lists them.
func newestFirst(l []redfishLogEntry) bool {
	if len(l) < 2 {
		return true
	}
	first, err1 := parseRedfishTime(l[0].Created)
	last, err2 := parseRedfishTime(l[len(l)-1].Created)
	return err1 == nil && err2 == nil && !first.Before(last)
}

// parseRedfishTime parses a date of Redfish, RFC 3339 with or without its
// offset (taken as UTC then).
func parseRedfishTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02T15:04:05", strings.TrimSuffix(s, "Z"))
}

// eventOf returns the event of a log entry, false for an entry without id
// or date.
func eventOf(log string, m redfishLogEntry) (Event, bool) {
	created, err := parseRedfishTime(m.Created)
	if m.ID == "" || err != nil {
		return Event{}, false
	}
	e := Event{Log: log, EntryID: m.ID, Created: created.UTC(), MessageID: m.MessageID,
		Message: strings.TrimSpace(m.Message), Sensor: m.Sensor, Repaired: m.Oem.Hpe.Repaired}
	switch m.Severity {
	case HealthCritical, HealthWarning:
		e.Severity = m.Severity
	default:
		e.Severity = HealthOK
	}
	if e.Sensor == "" {
		e.Sensor = m.Oem.Hpe.ClassDescription
	}
	if e.Sensor == "" {
		if s, ok := m.Oem.Hpe.Class.(string); ok {
			e.Sensor = s
		}
	}
	return e, true
}
