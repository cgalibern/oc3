# oc3-bmc

Reads the inventory of the servers from their management controllers, HPE iLO
(4 from firmware 2.30, 5, 6) and Dell iDRAC (8, 9), by Redfish, and completes
the properties of their nodes in the collector through its REST API.

It is optional and independent of the collector: a binary of its own, with its
own configuration, using the public API only (no database, no cache). Run it
where the BMC management network is reachable, often not from the collector.

Two modes:

* **poll**, with the collector integration (`bmc.enable`): the collector holds
  the BMC, their credentials, the rules, and applies the inventories; oc3-bmc
  asks it every minute which BMC to read and sends back what they report,
  inventory and health of the components. The collector image ships it as
  `/usr/bin/oc3-bmc`, to run as one more container of the collector service.
  See the book, *Collector › Server Management Controllers*.
* **sync**, standalone: the BMC, their credentials and the rules are in a
  local configuration, and oc3-bmc changes the nodes through the REST API as a
  NodeManager. Described below.

A poller configuration:

```yaml
collector:
  url: https://collector.example.com   # http://127.0.0.1:8081 in the collector pod
  user: bmc-poller@example.com         # the user a Manager declared the poller for
  password_file: /etc/oc3-bmc/collector.password
  # or: token_file: /etc/oc3-bmc/collector.token
  # ca_file: /etc/oc3-bmc/collector-ca.pem
concurrency: 4
timeout: 30s
retries: 2      # tries again of a request failing for a passing reason (5xx, 429, reset)
discovery:      # the limits of the discoveries the collector gives the poller
  concurrency: 16
  timeout: 3s   # each probe of an address
```

A poller also runs the discoveries the collector gives it: it probes the
unauthenticated Redfish service root of each address of a range, and sends the
HPE and Dell BMC found, which the collector declares.

Each BMC is read in one Redfish session (`SessionService/Sessions`, the
`X-Auth-Token`), deleted after the read, or by basic auth when the BMC has no
session service. The inventory read is sent when the health fails, and the
health when the inventory fails but the BMC answers.

```sh
oc3-bmc poll -config /etc/oc3-bmc/poller.yaml            # every minute, until stopped
oc3-bmc poll -config /etc/oc3-bmc/poller.yaml -every 0   # once
```

## What it sets

| Property | Redfish source | Default rule |
|---|---|---|
| `power_supply_nb` | power supplies present, `PowerSubsystem` or `Power` of the chassis | owned |
| `enclosureslot` | `Location.PartLocation` of a blade | owned |
| `assetname` | `AssetTag` of the system | owned |
| `enclosure` | name of the chassis `ContainedBy` | fill |
| `serial` | Dell: `SKU` (the service tag); else `SerialNumber` | fill |
| `model`, `manufacturer`, `bios_version` | the system | fill |
| `sp_version` | `FirmwareVersion` of the manager | fill |
| `loc_country`, `loc_city`, `loc_addr`, `loc_zip`, `loc_building`, `loc_floor`, `loc_room` | `Location.PostalAddress` of the chassis | fill |
| `loc_rack` | `Location.Placement.Rack` | fill |
| `loc_building`, `loc_room`, `loc_rack` (Dell) | `ServerTopology.1.*` attributes of the iDRAC, when the chassis location has none | fill |

* **owned**: the BMC is the source, the property is set when it differs. The
  agent never writes these.
* **fill**: set only when the node has no value: the agent, which writes
  `serial`, `model`, `manufacturer`, `bios_version`, `sp_version` and
  `enclosure` at each inventory push, or an operator stays the source.
* **off**: never set.

A value the BMC does not give never clears a property.

## Health of the components

As a poller of the collector (`oc3-bmc poll`), oc3-bmc also reads the health
(OK, Warning, Critical) of the components of each server, at the interval
`bmc.health_interval` of the collector configuration (5m by default, 0 to
disable; the inventory stays at `bmc.interval`, 24h by default):

| Kind | Redfish source |
|---|---|
| system, chassis | `Status` of the first system and of its chassis |
| processor, memory | the members of `Processors` and `Memory`, read only when `ProcessorSummary` or `MemorySummary` is not OK |
| storage, storage_controller, drive | `Storage` (controllers inline, drives read when the storage is not OK), `SimpleStorage` devices |
| power_supply | `Power.PowerSupplies`, or the `PowerSubsystem` power supplies |
| fan, temperature | `Thermal.Fans` and `Thermal.Temperatures`, or the `ThermalSubsystem` fans |

The absent components, and those of no health told, are left out. A server in
good health costs a few requests. The collector raises a dashboard alert `bmc
hardware degraded` per component in Warning (severity 1) or Critical (2),
which leaves with the repair, and `bmc not collected` when the health is not
read for three intervals. A BMC whose last read failed is read again in full
at the health interval, so that its state recovers soon.

```sh
oc3-bmc health -user root -password-file pw -insecure ilo-pa1-billing-db01   # the health, without the collector
```

## Logs of events

As a poller, oc3-bmc also reads the entries of the logs of events of each
server at `bmc.events_interval` of the collector configuration (15m by
default, 0 to disable): the Integrated Management Log (`IML`) of an HPE iLO,
in the log services of the first system, and the System Event Log (`SEL`) of
a Dell iDRAC, in those of the first manager. The other logs, the events of the
BMC itself (iLO `IEL`, iDRAC `Lclog`: sign-ins, configuration), are not read.

The collector gives, for each log, the date of the newest entry it keeps: only
the entries since are sent, 500 a log at most, the newest. A log never read
sends its last 30 days. The entries are asked expanded (`$expand`); a BMC
listing their links only has them read one by one, 200 at most a read. A log
listing the newest first, as the iDRAC does, is read until an entry older than
the cursor; one listing the oldest first, as the iLO does, to its end, 20
pages at most. No alert is raised on them: the collector lists them, and keeps
them `scheduler.task.trim.table.bmc_events.retention` days (365 by default).

```sh
oc3-bmc events -user root -password-file pw -insecure -days 7 ilo-pa1-billing-db01   # the last 7 days, without the collector
```

## Which node

The node bearing one of the serials of the server: the service tag of a Dell
(the SKU of its system), its serial number. The node names are not looked at,
the host name the BMC knows neither: they are not unique. With the collector
integration, a BMC whose serial several nodes bear is *ambiguous*, until an
operator chooses its node among them. In the standalone mode, `nodename` in the
configuration names the node of a BMC. The collector user only sees, and
changes, the nodes of the apps it is responsible for.

## Standalone configuration (sync)

```yaml
collector:
  url: https://collector.example.com
  # a NodeManager responsible for the apps of the nodes
  user: bmc-sync@example.com
  password_file: /etc/oc3-bmc/collector.password
  # or: token_file: /etc/oc3-bmc/collector.token
  # ca_file: /etc/oc3-bmc/collector-ca.pem
defaults:
  user: oc3-readonly
  password_file: /etc/oc3-bmc/bmc.password
  insecure: true    # the BMC serve self-signed certificates; or ca_file
  timeout: 30s
concurrency: 4
fields:             # overrides of the default rules
  loc_rack: owned
bmcs:
  - address: ilo-pa1-billing-db01.example.com
  - address: 10.10.0.21
    nodename: ly2-kafka01
    password_file: /etc/oc3-bmc/ly2.password
```

A read-only BMC account is enough: oc3-bmc only reads.

## Usage

```sh
oc3-bmc inventory -user root -password-file pw -insecure idrac-ly2-kafka01   # what a BMC tells
oc3-bmc sync -config config.yaml -dry-run                                    # the changes, none applied
oc3-bmc sync -config config.yaml                                             # apply, once
oc3-bmc sync -config config.yaml -every 24h                                  # apply every day
```

The changes are in the audit log of the collector (`node.change`), by the
collector user.

Image: `docker build -f bmc/Dockerfile --build-arg VERSION=<version> -t oc3-bmc .`
from the root of the repository, the configuration and the secrets mounted in
`/etc/oc3-bmc`, readable by the user 65534. It runs `poll -config
/etc/oc3-bmc/poller.yaml` by default; `sync -config /etc/oc3-bmc/config.yaml
-every 24h` for the standalone mode.

## Tests without hardware

`testdata/mockups` holds Redfish trees shaped as an iLO 5 (DL380 Gen10), an
iDRAC 9 (R740, with server topology attributes) and an MX740c sled in an
MX7000, written after the vendor API guides, and `rackmount1`, a subset of the
DMTF public-rackmount1 mockup with degraded components (see its README): the unit tests serve them behind
basic auth and TLS. The DMTF Redfish Mockup Server serves them as well:

```sh
docker run --rm -p 127.0.0.1:18101:8000 -v $PWD/bmc/testdata/mockups/ilo5:/mockup:ro \
    dmtf/redfish-mockup-server:latest -H 0.0.0.0 -p 8000 -D /mockup
oc3-bmc inventory http://127.0.0.1:18101
```

The mockup server has no authentication. A capture of a real BMC, made with
the DMTF Redfish Mockup Creator and anonymized, can be added as a new tree.
