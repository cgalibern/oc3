package serverhandlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v4"
	"github.com/spf13/viper"

	"github.com/opensvc/oc3/bmc"
	"github.com/opensvc/oc3/cdb"
	"github.com/opensvc/oc3/server"
	"github.com/opensvc/oc3/util/echolog"
)

// The discoveries of BMC: a range of addresses a poller probes by the
// unauthenticated Redfish service root, the HPE and Dell BMC found declared
// with the settings of the discovery, then matched to their node by serial.

// bmcDiscoveryMax is the count of addresses a discovery probes at most,
// bmc.discovery.max_addresses.
func bmcDiscoveryMax() int {
	if n := viper.GetInt("bmc.discovery.max_addresses"); n > 0 {
		return n
	}
	return bmc.DefaultDiscoveryMax
}

// bmcDiscoveryMinEvery is the shortest interval of a recurring discovery.
const bmcDiscoveryMinEvery = time.Hour

func bmcDiscoveryResponse(d cdb.BMCDiscovery) server.BmcDiscovery {
	return server.BmcDiscovery{Id: int(d.ID), Addresses: d.Addresses, Scheme: server.BmcDiscoveryScheme(d.Scheme), Port: d.Port,
		PollerId: outInt(d.PollerID), PollerName: d.PollerName, CredentialId: outInt(d.CredentialID), CredentialName: d.CredentialName,
		Insecure: d.Insecure, EveryS: int(d.Every / time.Second), RunRequested: d.RunRequested, LastRun: d.LastRun,
		LastError: d.LastError, Probed: d.Probed, Found: d.Found, Declared: d.Declared, CreatedBy: d.CreatedBy,
		Created: d.Created, Updated: d.Updated}
}

// requireBMCManager refuses the requests of a user who is no Manager, the
// integration disabled.
func requireBMCManager(c echo.Context) error {
	if err := requireBMC(c); err != nil {
		return err
	}
	return requireManager(c)
}

// GetBmcDiscoveries handles GET /bmc/discoveries.
func (a *Api) GetBmcDiscoveries(c echo.Context) error {
	log := echolog.GetLogHandler(c, "GetBmcDiscoveries")
	if err := requireBMCManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	l, err := a.ODB.BMCDiscoveries(ctx)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot list the discoveries")
	}
	data := make([]server.BmcDiscovery, len(l))
	for i, d := range l {
		data[i] = bmcDiscoveryResponse(d)
	}
	return c.JSON(http.StatusOK, server.BmcDiscoveryList{Data: data, MaxAddresses: bmcDiscoveryMax()})
}

func (a *Api) readBMCDiscoveryInput(c echo.Context, ctx context.Context) (cdb.BMCDiscoveryInput, error) {
	var body server.BmcDiscoveryInput
	if err := c.Bind(&body); err != nil {
		return cdb.BMCDiscoveryInput{}, httpErrorf(http.StatusBadRequest, "%s", err)
	}
	in := cdb.BMCDiscoveryInput{Addresses: strings.TrimSpace(body.Addresses), Scheme: "https", Insecure: true,
		PollerID: optInt(body.PollerId), CredentialID: optInt(body.CredentialId)}
	if body.Scheme != nil {
		in.Scheme = string(*body.Scheme)
	}
	if in.Scheme != "https" && in.Scheme != "http" {
		return in, httpErrorf(http.StatusBadRequest, "scheme: https or http")
	}
	in.Port = map[string]int{"https": 443, "http": 80}[in.Scheme]
	if body.Port != nil {
		in.Port = *body.Port
	}
	if in.Port < 1 || in.Port > 65535 {
		return in, httpErrorf(http.StatusBadRequest, "port: 1 to 65535")
	}
	if body.Insecure != nil {
		in.Insecure = *body.Insecure
	}
	if body.EveryS != nil {
		in.Every = time.Duration(*body.EveryS) * time.Second
	}
	if in.Every < 0 || (in.Every > 0 && in.Every < bmcDiscoveryMinEvery) {
		return in, httpErrorf(http.StatusBadRequest, "every_s: 0, or at least %d", int(bmcDiscoveryMinEvery/time.Second))
	}
	if len(in.Addresses) > 1024 {
		return in, httpErrorf(http.StatusBadRequest, "addresses: at most 1024 characters")
	}
	if _, err := bmc.ExpandAddresses(in.Addresses, bmcDiscoveryMax()); err != nil {
		return in, httpErrorf(http.StatusBadRequest, "addresses: %s", err)
	}
	if in.CredentialID != nil {
		if cr, err := a.ODB.BMCCredential(ctx, *in.CredentialID); err != nil {
			return in, err
		} else if cr == nil {
			return in, httpErrorf(http.StatusBadRequest, "unknown BMC credentials %d", *in.CredentialID)
		}
	}
	if in.PollerID != nil {
		if p, err := a.ODB.BMCPoller(ctx, *in.PollerID); err != nil {
			return in, err
		} else if p == nil {
			return in, httpErrorf(http.StatusBadRequest, "unknown BMC poller %d", *in.PollerID)
		}
	}
	return in, nil
}

func (a *Api) bmcDiscoveryOut(c echo.Context, ctx context.Context, log *slog.Logger, id int64, code int) error {
	d, err := a.ODB.BMCDiscovery(ctx, id)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the discovery")
	}
	if d == nil {
		return JSONProblemf(c, http.StatusNotFound, "no discovery %d", id)
	}
	return c.JSON(code, bmcDiscoveryResponse(*d))
}

// PostBmcDiscoveries handles POST /bmc/discoveries.
func (a *Api) PostBmcDiscoveries(c echo.Context) error {
	log := echolog.GetLogHandler(c, "PostBmcDiscoveries")
	if err := requireBMCManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	in, err := a.readBMCDiscoveryInput(c, ctx)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the discovery")
	}
	by, _ := c.Get(XUserEmail).(string)
	id, err := a.ODB.InsertBMCDiscovery(ctx, in, by)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot declare the discovery")
	}
	a.bmcAudit(c, ctx, log, "bmc.discovery.create", "BMC discovery of %(addresses)s declared", map[string]any{"addresses": in.Addresses})
	return a.bmcDiscoveryOut(c, ctx, log, id, http.StatusCreated)
}

// existingBMCDiscovery returns the discovery, else writes a 404.
func (a *Api) existingBMCDiscovery(c echo.Context, ctx context.Context, log *slog.Logger, id int64) (*cdb.BMCDiscovery, error) {
	d, err := a.ODB.BMCDiscovery(ctx, id)
	if err != nil {
		return nil, a.bmcProblem(c, log, err, "cannot read the discovery")
	}
	if d == nil {
		return nil, denyRequest(c, http.StatusNotFound, "no discovery %d", id)
	}
	return d, nil
}

// PostBmcDiscovery handles POST /bmc/discoveries/{discovery_id}.
func (a *Api) PostBmcDiscovery(c echo.Context, discoveryID server.InPathBmcDiscoveryId) error {
	log := echolog.GetLogHandler(c, "PostBmcDiscovery")
	if err := requireBMCManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	d, err := a.existingBMCDiscovery(c, ctx, log, int64(discoveryID))
	if err != nil {
		return err
	}
	in, err := a.readBMCDiscoveryInput(c, ctx)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the discovery")
	}
	if err := a.ODB.UpdateBMCDiscovery(ctx, d.ID, in); err != nil {
		return a.bmcProblem(c, log, err, "cannot change the discovery")
	}
	a.bmcAudit(c, ctx, log, "bmc.discovery.change", "BMC discovery of %(addresses)s changed", map[string]any{"addresses": in.Addresses})
	return a.bmcDiscoveryOut(c, ctx, log, d.ID, http.StatusOK)
}

// DeleteBmcDiscovery handles DELETE /bmc/discoveries/{discovery_id}.
func (a *Api) DeleteBmcDiscovery(c echo.Context, discoveryID server.InPathBmcDiscoveryId) error {
	log := echolog.GetLogHandler(c, "DeleteBmcDiscovery")
	if err := requireBMCManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	d, err := a.existingBMCDiscovery(c, ctx, log, int64(discoveryID))
	if err != nil {
		return err
	}
	if _, err := a.ODB.DeleteBMCDiscovery(ctx, d.ID); err != nil {
		return a.bmcProblem(c, log, err, "cannot delete the discovery")
	}
	a.bmcAudit(c, ctx, log, "bmc.discovery.delete", "BMC discovery of %(addresses)s deleted", map[string]any{"addresses": d.Addresses})
	return c.NoContent(http.StatusNoContent)
}

// PostBmcDiscoveryRun handles POST /bmc/discoveries/{discovery_id}/run.
func (a *Api) PostBmcDiscoveryRun(c echo.Context, discoveryID server.InPathBmcDiscoveryId) error {
	log := echolog.GetLogHandler(c, "PostBmcDiscoveryRun")
	if err := requireBMCManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	d, err := a.existingBMCDiscovery(c, ctx, log, int64(discoveryID))
	if err != nil {
		return err
	}
	if err := a.ODB.RequestBMCDiscoveryRun(ctx, d.ID); err != nil {
		return a.bmcProblem(c, log, err, "cannot ask the run")
	}
	return a.bmcDiscoveryOut(c, ctx, log, d.ID, http.StatusOK)
}

// bmcDiscoveryTasks returns the discoveries the poller has to run now.
func (a *Api) bmcDiscoveryTasks(ctx context.Context, pollerID int64) ([]server.BmcDiscoveryTask, error) {
	l, err := a.ODB.BMCDiscoveryTasks(ctx, pollerID)
	if err != nil {
		return nil, err
	}
	tasks := make([]server.BmcDiscoveryTask, len(l))
	for i, d := range l {
		tasks[i] = server.BmcDiscoveryTask{Id: int(d.ID), Addresses: d.Addresses, Scheme: d.Scheme, Port: d.Port, Insecure: d.Insecure}
	}
	return tasks, nil
}

// normalizeBMCAddress returns the address of a BMC as scheme://host:port,
// https and its port by default, for the comparison of two addresses.
func normalizeBMCAddress(address string) string {
	a := strings.TrimRight(strings.TrimSpace(address), "/")
	if !strings.Contains(a, "://") {
		a = "https://" + a
	}
	u, err := url.Parse(a)
	if err != nil || u.Hostname() == "" {
		return strings.ToLower(address)
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[strings.ToLower(u.Scheme)]
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

// PostBmcPollerDiscoveryResult handles POST /bmc/poller/discoveries/{discovery_id}/result.
func (a *Api) PostBmcPollerDiscoveryResult(c echo.Context, discoveryID server.InPathBmcDiscoveryId) error {
	log := echolog.GetLogHandler(c, "PostBmcPollerDiscoveryResult")
	if err := requireBMC(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	p, err := a.callerBMCPoller(c, ctx, log)
	if err != nil {
		return err
	}
	d, err := a.ODB.BMCDiscovery(ctx, int64(discoveryID))
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the discovery")
	}
	if d == nil || d.PollerID == nil || *d.PollerID != p.ID {
		return JSONProblemf(c, http.StatusNotFound, "no discovery %d assigned to the poller %s", discoveryID, p.Name)
	}
	var body server.BmcDiscoveryResult
	if err := c.Bind(&body); err != nil {
		return JSONProblem(c, http.StatusBadRequest, err.Error())
	}
	if body.Error != nil && *body.Error != "" {
		msg := *body.Error
		if len(msg) > 2000 {
			msg = msg[:2000]
		}
		if err := a.ODB.SetBMCDiscoveryResult(ctx, d.ID, msg, body.Probed, 0, 0); err != nil {
			return a.bmcProblem(c, log, err, "cannot record the result")
		}
		return c.NoContent(http.StatusNoContent)
	}
	endpoints, err := a.ODB.BMCEndpoints(ctx)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot list the BMC")
	}
	known := make(map[string]bool, len(endpoints))
	for _, e := range endpoints {
		known[normalizeBMCAddress(e.Address)] = true
	}
	var declared []string
	for _, f := range body.Found {
		address := strings.TrimSpace(f.Address)
		key := normalizeBMCAddress(address)
		if address == "" || len(address) > 255 || strings.ContainsAny(address, " \t\n") || known[key] {
			continue
		}
		known[key] = true
		in := cdb.BMCEndpointInput{Address: address, CredentialID: d.CredentialID, PollerID: d.PollerID, Insecure: d.Insecure}
		if _, err := a.ODB.InsertBMCEndpoint(ctx, in, "discovery:"+strconv.FormatInt(d.ID, 10)); errors.Is(err, cdb.ErrBMCDuplicate) {
			continue
		} else if err != nil {
			return a.bmcProblem(c, log, err, "cannot declare the BMC "+address)
		}
		declared = append(declared, address)
	}
	if err := a.ODB.SetBMCDiscoveryResult(ctx, d.ID, "", body.Probed, len(body.Found), len(declared)); err != nil {
		return a.bmcProblem(c, log, err, "cannot record the result")
	}
	if len(declared) > 0 {
		if err := a.ODB.Log(ctx, cdb.LogEntry{Action: "bmc.discovery.run", User: "bmc:" + p.Name, Level: "info",
			Fmt:  "BMC discovery of %(addresses)s declared %(count)s BMC: %(declared)s",
			Dict: map[string]any{"addresses": d.Addresses, "count": len(declared), "declared": strings.Join(declared, ", ")}}); err != nil {
			log.Error("cannot write the audit log", "error", err)
		}
	}
	if err := a.ODB.Session.NotifyChanges(ctx); err != nil {
		log.Debug("cannot notify changes", "error", err)
	}
	return c.NoContent(http.StatusNoContent)
}
