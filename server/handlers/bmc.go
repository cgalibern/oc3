package serverhandlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/spf13/viper"

	"github.com/opensvc/oc3/bmc"
	"github.com/opensvc/oc3/cdb"
	"github.com/opensvc/oc3/safe"
	"github.com/opensvc/oc3/server"
	"github.com/opensvc/oc3/util/echolog"
	"github.com/opensvc/oc3/util/logkey"
	"github.com/opensvc/oc3/xauth"
)

// The BMC integration, optional (bmc.enable): the collector holds the BMC to
// read, their credentials sealed in the safe, and the rules of the node
// properties; the oc3-bmc pollers read the BMC by Redfish and send the
// inventories, applied here.

// bmcInterval is the interval between two collects of a BMC.
func bmcInterval() time.Duration {
	if d := viper.GetDuration("bmc.interval"); d > 0 {
		return d
	}
	return 24 * time.Hour
}

// bmcHealthInterval is the interval between two reads of the health of the
// components of a BMC, bmc.health_interval, 5 minutes by default; 0 when set
// to 0, the health not read.
func bmcHealthInterval() time.Duration {
	if !viper.IsSet("bmc.health_interval") {
		return 5 * time.Minute
	}
	if d := viper.GetDuration("bmc.health_interval"); d > 0 {
		return d
	}
	return 0
}

// bmcEventsInterval is the interval between two reads of the logs of events
// of a BMC (IML, SEL), bmc.events_interval, 15 minutes by default; 0 when set
// to 0, the events not read.
func bmcEventsInterval() time.Duration {
	if !viper.IsSet("bmc.events_interval") {
		return 15 * time.Minute
	}
	if d := viper.GetDuration("bmc.events_interval"); d > 0 {
		return d
	}
	return 0
}

// bmcEventsFirstDays are the days of entries a first read of a log of events
// takes, not its whole history.
const bmcEventsFirstDays = 30

// requireBMC refuses the requests when the BMC integration is disabled, and
// those not made by a user.
func requireBMC(c echo.Context) error {
	if err := requireUserAuth(c); err != nil {
		return err
	}
	if !viper.GetBool("bmc.enable") {
		return denyRequest(c, http.StatusNotFound, "the BMC integration is disabled: set bmc.enable")
	}
	return nil
}

func bmcCredentialLabel(id int64) string {
	return "bmc-credential:" + strconv.FormatInt(id, 10)
}

func bmcCtx(c echo.Context, a *Api) (context.Context, context.CancelFunc) {
	return context.WithTimeout(c.Request().Context(), a.SyncTimeout)
}

func optInt(p *int) *int64 {
	if p == nil {
		return nil
	}
	v := int64(*p)
	return &v
}

func outInt(p *int64) *int {
	if p == nil {
		return nil
	}
	v := int(*p)
	return &v
}

// --- status

// GetBmcStatus handles GET /bmc/status.
func (a *Api) GetBmcStatus(c echo.Context) error {
	if err := requireUserAuth(c); err != nil {
		return err
	}
	status := server.BmcStatus{Enabled: viper.GetBool("bmc.enable"), IntervalS: int(bmcInterval() / time.Second),
		HealthIntervalS: int(bmcHealthInterval() / time.Second), EventsIntervalS: int(bmcEventsInterval() / time.Second)}
	if status.Enabled {
		ctx, cancel := bmcCtx(c, a)
		defer cancel()
		l, err := a.ODB.BMCPollers(ctx)
		if err != nil {
			echolog.GetLogHandler(c, "GetBmcStatus").Error("cannot list the pollers", logkey.Error, err)
			return JSONProblemf(c, http.StatusInternalServerError, "cannot list the pollers")
		}
		status.Pollers = len(l)
		scope, err := a.newBMCScope(c, ctx)
		if err != nil {
			echolog.GetLogHandler(c, "GetBmcStatus").Error("cannot read the apps of the user", logkey.Error, err)
			return JSONProblemf(c, http.StatusInternalServerError, "cannot read the apps of the user")
		}
		endpoints, err := a.ODB.BMCEndpoints(ctx)
		if err != nil {
			echolog.GetLogHandler(c, "GetBmcStatus").Error("cannot list the BMC", logkey.Error, err)
			return JSONProblemf(c, http.StatusInternalServerError, "cannot list the BMC")
		}
		for _, e := range endpoints {
			if e.NodeID == "" && (e.State == cdb.BMCStateUnmatched || e.State == cdb.BMCStateAmbiguous) && scope.sees(e) {
				status.Unattached++
			}
		}
	}
	return c.JSON(http.StatusOK, status)
}

// --- pollers

func bmcPollerResponse(p cdb.BMCPoller) server.BmcPoller {
	return server.BmcPoller{Id: int(p.ID), Name: p.Name, Site: p.Site, UserId: int(p.UserID), UserEmail: p.UserEmail,
		Version: p.Version, LastSeen: p.LastSeen, Created: p.Created, Updated: p.Updated}
}

// GetBmcPollers handles GET /bmc/pollers.
func (a *Api) GetBmcPollers(c echo.Context) error {
	if err := requireBMC(c); err != nil {
		return err
	}
	if err := requireManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	l, err := a.ODB.BMCPollers(ctx)
	if err != nil {
		echolog.GetLogHandler(c, "GetBmcPollers").Error("cannot list the pollers", logkey.Error, err)
		return JSONProblemf(c, http.StatusInternalServerError, "cannot list the pollers")
	}
	data := make([]server.BmcPoller, len(l))
	for i, p := range l {
		data[i] = bmcPollerResponse(p)
	}
	return c.JSON(http.StatusOK, server.BmcPollerList{Data: data})
}

func (a *Api) readBMCPollerInput(c echo.Context, ctx context.Context) (name, site string, userID int64, err error) {
	var body server.BmcPollerInput
	if err := c.Bind(&body); err != nil {
		return "", "", 0, httpErrorf(http.StatusBadRequest, "%s", err)
	}
	name = strings.TrimSpace(body.Name)
	if !formConnectorName.MatchString(name) {
		return "", "", 0, httpErrorf(http.StatusBadRequest, "name: 1 to 64 letters, digits, \".\", \"_\" or \"-\" expected")
	}
	if body.Site != nil {
		site = strings.TrimSpace(*body.Site)
	}
	if body.UserId <= 0 {
		return "", "", 0, httpErrorf(http.StatusBadRequest, "user_id is required")
	}
	if ok, err := a.ODB.UserExists(ctx, int64(body.UserId)); err != nil {
		return "", "", 0, err
	} else if !ok {
		return "", "", 0, httpErrorf(http.StatusBadRequest, "unknown user %d", body.UserId)
	}
	return name, site, int64(body.UserId), nil
}

// PostBmcPollers handles POST /bmc/pollers.
func (a *Api) PostBmcPollers(c echo.Context) error {
	log := echolog.GetLogHandler(c, "PostBmcPollers")
	if err := requireBMC(c); err != nil {
		return err
	}
	if err := requireManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	name, site, userID, err := a.readBMCPollerInput(c, ctx)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the poller")
	}
	id, err := a.ODB.InsertBMCPoller(ctx, name, site, userID)
	if errors.Is(err, cdb.ErrBMCDuplicate) {
		return JSONProblemf(c, http.StatusConflict, "a poller has the name %s or the user %d already", name, userID)
	} else if err != nil {
		log.Error("cannot create the poller", logkey.Error, err)
		return JSONProblemf(c, http.StatusInternalServerError, "cannot create the poller")
	}
	a.bmcAudit(c, ctx, log, "bmc.poller.create", "BMC poller %(name)s created", map[string]any{"name": name, "site": site})
	return a.bmcPollerOut(c, ctx, log, id, http.StatusCreated)
}

func (a *Api) bmcPollerOut(c echo.Context, ctx context.Context, log *slog.Logger, id int64, code int) error {
	p, err := a.ODB.BMCPoller(ctx, id)
	if err != nil || p == nil {
		log.Error("cannot read the poller", logkey.Error, err)
		return JSONProblemf(c, http.StatusInternalServerError, "cannot read the poller")
	}
	return c.JSON(code, bmcPollerResponse(*p))
}

// PostBmcPoller handles POST /bmc/pollers/{poller_id}.
func (a *Api) PostBmcPoller(c echo.Context, pollerID server.InPathBmcPollerId) error {
	log := echolog.GetLogHandler(c, "PostBmcPoller")
	if err := requireBMC(c); err != nil {
		return err
	}
	if err := requireManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	if p, err := a.ODB.BMCPoller(ctx, int64(pollerID)); err != nil {
		return a.bmcProblem(c, log, err, "cannot read the poller")
	} else if p == nil {
		return JSONProblemf(c, http.StatusNotFound, "no poller %d", pollerID)
	}
	name, site, userID, err := a.readBMCPollerInput(c, ctx)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the poller")
	}
	if err := a.ODB.UpdateBMCPoller(ctx, int64(pollerID), name, site, userID); errors.Is(err, cdb.ErrBMCDuplicate) {
		return JSONProblemf(c, http.StatusConflict, "a poller has the name %s or the user %d already", name, userID)
	} else if err != nil {
		return a.bmcProblem(c, log, err, "cannot change the poller")
	}
	a.bmcAudit(c, ctx, log, "bmc.poller.change", "BMC poller %(name)s changed", map[string]any{"name": name, "site": site})
	return a.bmcPollerOut(c, ctx, log, int64(pollerID), http.StatusOK)
}

// DeleteBmcPoller handles DELETE /bmc/pollers/{poller_id}.
func (a *Api) DeleteBmcPoller(c echo.Context, pollerID server.InPathBmcPollerId) error {
	log := echolog.GetLogHandler(c, "DeleteBmcPoller")
	if err := requireBMC(c); err != nil {
		return err
	}
	if err := requireManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	found, err := a.ODB.DeleteBMCPoller(ctx, int64(pollerID))
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot delete the poller")
	} else if !found {
		return JSONProblemf(c, http.StatusNotFound, "no poller %d", pollerID)
	}
	a.bmcAudit(c, ctx, log, "bmc.poller.delete", "BMC poller %(id)s deleted", map[string]any{"id": pollerID})
	return c.NoContent(http.StatusNoContent)
}

// --- credentials

func bmcCredentialResponse(cr cdb.BMCCredential) server.BmcCredential {
	return server.BmcCredential{Id: int(cr.ID), Name: cr.Name, Username: cr.Username, HasPassword: cr.Secrets != nil,
		UpdatedBy: cr.UpdatedBy, Created: cr.Created, Updated: cr.Updated}
}

// GetBmcCredentials handles GET /bmc/credentials.
func (a *Api) GetBmcCredentials(c echo.Context) error {
	if err := requireBMC(c); err != nil {
		return err
	}
	if err := requireManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	l, err := a.ODB.BMCCredentials(ctx)
	if err != nil {
		echolog.GetLogHandler(c, "GetBmcCredentials").Error("cannot list the credentials", logkey.Error, err)
		return JSONProblemf(c, http.StatusInternalServerError, "cannot list the credentials")
	}
	data := make([]server.BmcCredential, len(l))
	for i, cr := range l {
		data[i] = bmcCredentialResponse(cr)
	}
	return c.JSON(http.StatusOK, server.BmcCredentialList{Data: data})
}

// sealBMCPassword seals the password of the profile id.
func (a *Api) sealBMCPassword(id int64, password string) (*cdb.SealedSecret, error) {
	if a.Safe == nil || a.Safe.Ring == nil || a.Safe.Ring.Active() == nil {
		return nil, httpErrorf(http.StatusBadRequest, "the BMC passwords are sealed with the safe master key: configure safe.keys_file")
	}
	plain, err := json.Marshal(map[string]string{"password": password})
	if err != nil {
		return nil, err
	}
	sealed, err := safe.SealSecret(a.Safe.Ring, bmcCredentialLabel(id), plain)
	if err != nil {
		return nil, err
	}
	return &cdb.SealedSecret{Content: sealed.Content, KeyID: sealed.KeyID, WrappedKey: sealed.WrappedKey}, nil
}

// openBMCPassword returns the password of a profile, "" when it has none.
func (a *Api) openBMCPassword(cr *cdb.BMCCredential) (string, error) {
	if cr.Secrets == nil {
		return "", nil
	}
	if a.Safe == nil || a.Safe.Ring == nil {
		return "", fmt.Errorf("the password of the BMC credentials %s is sealed, but no safe master key is configured (safe.keys_file)", cr.Name)
	}
	plain, err := safe.OpenSecret(a.Safe.Ring, bmcCredentialLabel(cr.ID), cr.Secrets.Content, cr.Secrets.KeyID, cr.Secrets.WrappedKey)
	if err != nil {
		return "", fmt.Errorf("the password of the BMC credentials %s does not open: %w", cr.Name, err)
	}
	var m map[string]string
	if err := json.Unmarshal(plain, &m); err != nil {
		return "", fmt.Errorf("the password of the BMC credentials %s is unreadable", cr.Name)
	}
	return m["password"], nil
}

func readBMCCredentialInput(c echo.Context) (server.BmcCredentialInput, error) {
	var body server.BmcCredentialInput
	if err := c.Bind(&body); err != nil {
		return body, httpErrorf(http.StatusBadRequest, "%s", err)
	}
	body.Name = strings.TrimSpace(body.Name)
	if !formConnectorName.MatchString(body.Name) {
		return body, httpErrorf(http.StatusBadRequest, "name: 1 to 64 letters, digits, \".\", \"_\" or \"-\" expected")
	}
	if len(body.Username) > 128 {
		return body, httpErrorf(http.StatusBadRequest, "username: 128 characters at most")
	}
	return body, nil
}

// PostBmcCredentials handles POST /bmc/credentials.
func (a *Api) PostBmcCredentials(c echo.Context) error {
	log := echolog.GetLogHandler(c, "PostBmcCredentials")
	if err := requireBMC(c); err != nil {
		return err
	}
	if err := requireManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	body, err := readBMCCredentialInput(c)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the credentials")
	}
	if body.Password != nil && *body.Password != "" && (a.Safe == nil || a.Safe.Ring == nil || a.Safe.Ring.Active() == nil) {
		return JSONProblemf(c, http.StatusBadRequest, "the BMC passwords are sealed with the safe master key: configure safe.keys_file")
	}
	by, _ := c.Get(XUserEmail).(string)
	var id int64
	err = a.ODB.RunInTx(ctx, nil, func(tx *cdb.DB) error {
		var err error
		if id, err = tx.InsertBMCCredential(ctx, body.Name, body.Username, by); err != nil {
			return err
		}
		if body.Password == nil || *body.Password == "" {
			return nil
		}
		sealed, err := a.sealBMCPassword(id, *body.Password)
		if err != nil {
			return err
		}
		return tx.UpdateBMCCredential(ctx, id, body.Name, body.Username, by, sealed)
	})
	if errors.Is(err, cdb.ErrBMCDuplicate) {
		return JSONProblemf(c, http.StatusConflict, "a BMC credentials profile is named %s already", body.Name)
	} else if err != nil {
		return a.bmcProblem(c, log, err, "cannot create the credentials")
	}
	a.bmcAudit(c, ctx, log, "bmc.credential.create", "BMC credentials %(name)s created", map[string]any{"name": body.Name})
	return a.bmcCredentialOut(c, ctx, log, id, http.StatusCreated)
}

func (a *Api) bmcCredentialOut(c echo.Context, ctx context.Context, log *slog.Logger, id int64, code int) error {
	cr, err := a.ODB.BMCCredential(ctx, id)
	if err != nil || cr == nil {
		log.Error("cannot read the credentials", logkey.Error, err)
		return JSONProblemf(c, http.StatusInternalServerError, "cannot read the credentials")
	}
	return c.JSON(code, bmcCredentialResponse(*cr))
}

// PostBmcCredential handles POST /bmc/credentials/{credential_id}.
func (a *Api) PostBmcCredential(c echo.Context, credentialID server.InPathBmcCredentialId) error {
	log := echolog.GetLogHandler(c, "PostBmcCredential")
	if err := requireBMC(c); err != nil {
		return err
	}
	if err := requireManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	id := int64(credentialID)
	if cr, err := a.ODB.BMCCredential(ctx, id); err != nil {
		return a.bmcProblem(c, log, err, "cannot read the credentials")
	} else if cr == nil {
		return JSONProblemf(c, http.StatusNotFound, "no BMC credentials %d", id)
	}
	body, err := readBMCCredentialInput(c)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the credentials")
	}
	var sealed *cdb.SealedSecret
	if body.Password != nil {
		if sealed, err = a.sealBMCPassword(id, *body.Password); err != nil {
			return a.bmcProblem(c, log, err, "cannot seal the password")
		}
	}
	by, _ := c.Get(XUserEmail).(string)
	if err := a.ODB.UpdateBMCCredential(ctx, id, body.Name, body.Username, by, sealed); errors.Is(err, cdb.ErrBMCDuplicate) {
		return JSONProblemf(c, http.StatusConflict, "a BMC credentials profile is named %s already", body.Name)
	} else if err != nil {
		return a.bmcProblem(c, log, err, "cannot change the credentials")
	}
	a.bmcAudit(c, ctx, log, "bmc.credential.change", "BMC credentials %(name)s changed", map[string]any{
		"name": body.Name, "password_changed": body.Password != nil,
	})
	return a.bmcCredentialOut(c, ctx, log, id, http.StatusOK)
}

// DeleteBmcCredential handles DELETE /bmc/credentials/{credential_id}.
func (a *Api) DeleteBmcCredential(c echo.Context, credentialID server.InPathBmcCredentialId) error {
	log := echolog.GetLogHandler(c, "DeleteBmcCredential")
	if err := requireBMC(c); err != nil {
		return err
	}
	if err := requireManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	found, err := a.ODB.DeleteBMCCredential(ctx, int64(credentialID))
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot delete the credentials")
	} else if !found {
		return JSONProblemf(c, http.StatusNotFound, "no BMC credentials %d", credentialID)
	}
	a.bmcAudit(c, ctx, log, "bmc.credential.delete", "BMC credentials %(id)s deleted", map[string]any{"id": credentialID})
	return c.NoContent(http.StatusNoContent)
}

// --- endpoints

func bmcEndpointResponse(e cdb.BMCEndpoint) server.BmcEndpoint {
	return server.BmcEndpoint{Id: int(e.ID), Address: e.Address, NodeId: e.NodeID, Nodename: e.Nodename,
		CredentialId: outInt(e.CredentialID), CredentialName: e.CredentialName,
		PollerId: outInt(e.PollerID), PollerName: e.PollerName, Insecure: e.Insecure,
		State: server.BmcEndpointState(e.State), LastError: e.LastError, LastCollect: e.LastCollect,
		RefreshRequested: e.RefreshRequested, Approved: e.Approved, Health: server.BmcEndpointHealth(e.Health),
		LastHealth: e.LastHealth, CreatedBy: e.CreatedBy, Created: e.Created, Updated: e.Updated}
}

// bmcScope tells the BMC a user sees and changes: all for a Manager, those of
// the nodes of the apps the user is responsible for otherwise.
// bmcScope tells the BMC a user sees: all for a Manager; for the others, the
// BMC of the nodes of their apps, and those they declared not matched yet.
type bmcScope struct {
	all  bool
	apps []string
	user string
}

func (a *Api) newBMCScope(c echo.Context, ctx context.Context) (*bmcScope, error) {
	if IsManager(c) {
		return &bmcScope{all: true}, nil
	}
	apps, err := a.ODB.AppsForGroups(ctx, UserGroupsFromContext(c))
	if err != nil {
		return nil, err
	}
	user, _ := c.Get(XUserEmail).(string)
	return &bmcScope{apps: apps, user: user}, nil
}

func (s *bmcScope) sees(e cdb.BMCEndpoint) bool {
	if s.all {
		return true
	}
	if e.NodeID == "" {
		return s.user != "" && e.CreatedBy == s.user
	}
	return s.seesApp(e.NodeApp)
}

func (s *bmcScope) seesApp(app string) bool {
	return s.all || slices.ContainsFunc(s.apps, func(a string) bool { return strings.EqualFold(a, app) })
}

// GetBmcEndpoints handles GET /bmc/endpoints, a list as the others.
func (a *Api) GetBmcEndpoints(c echo.Context, params server.GetBmcEndpointsParams) error {
	if err := requireBMC(c); err != nil {
		return err
	}
	return a.handleList(c, "GetBmcEndpoints", "bmc_endpoint", listEndpointParams{
		props: params.Props, limit: params.Limit, offset: params.Offset,
		meta: params.Meta, stats: params.Stats, orderby: params.Orderby, groupby: params.Groupby,
		filter: params.Filter,
	}, func(ctx context.Context, p cdb.ListParams) ([]map[string]any, error) {
		user, _ := c.Get(XUserEmail).(string)
		return a.ODB.GetBMCEndpointsList(ctx, p, user)
	})
}

// visibleBMCEndpoint returns the BMC id when the user sees it, else writes a
// 404.
func (a *Api) visibleBMCEndpoint(c echo.Context, ctx context.Context, log *slog.Logger, id int64) (*cdb.BMCEndpoint, error) {
	e, err := a.ODB.BMCEndpoint(ctx, id)
	if err != nil {
		log.Error("cannot read the BMC", logkey.Error, err)
		return nil, denyRequest(c, http.StatusInternalServerError, "cannot read the BMC")
	}
	if e == nil {
		return nil, denyRequest(c, http.StatusNotFound, "no BMC %d", id)
	}
	scope, err := a.newBMCScope(c, ctx)
	if err != nil {
		log.Error("cannot check the responsibility", logkey.Error, err)
		return nil, denyRequest(c, http.StatusInternalServerError, "cannot check the responsibility")
	}
	if !scope.sees(*e) {
		return nil, denyRequest(c, http.StatusNotFound, "no BMC %d", id)
	}
	return e, nil
}

// requireBMCChanger checks the user may change the BMC of the node: a
// Manager, or a NodeManager responsible for the node. nodeID empty, a BMC not
// matched yet: a NodeManager, the visibility of the BMC limiting it to those
// they declared.
func (a *Api) requireBMCChanger(c echo.Context, ctx context.Context, log *slog.Logger, nodeID string) error {
	if IsManager(c) {
		return nil
	}
	if !IsNodeManager(c) {
		return denyRequest(c, http.StatusForbidden, "NodeManager privilege required")
	}
	if nodeID == "" {
		return nil
	}
	ok, err := a.ODB.NodeResponsible(ctx, nodeID, UserGroupsFromContext(c), false)
	if err != nil {
		log.Error("cannot check the node responsibility", logkey.Error, err)
		return denyRequest(c, http.StatusInternalServerError, "cannot check the node responsibility")
	}
	if !ok {
		return denyRequest(c, http.StatusForbidden, "you are not responsible for the node %s", nodeID)
	}
	return nil
}

func (a *Api) readBMCEndpointInput(c echo.Context, ctx context.Context) (cdb.BMCEndpointInput, error) {
	var body server.BmcEndpointInput
	if err := c.Bind(&body); err != nil {
		return cdb.BMCEndpointInput{}, httpErrorf(http.StatusBadRequest, "%s", err)
	}
	in := cdb.BMCEndpointInput{Address: strings.TrimSpace(body.Address), Insecure: true,
		CredentialID: optInt(body.CredentialId), PollerID: optInt(body.PollerId)}
	if body.Insecure != nil {
		in.Insecure = *body.Insecure
	}
	if body.NodeId != nil {
		in.NodeID = strings.TrimSpace(*body.NodeId)
	}
	if in.Address == "" || len(in.Address) > 255 || strings.ContainsAny(in.Address, " \t\n") {
		return in, httpErrorf(http.StatusBadRequest, "address: a host name or an address, optionally with a scheme and a port")
	}
	if in.NodeID != "" {
		if n, err := a.ODB.NodeByNodeID(ctx, in.NodeID); err != nil {
			return in, err
		} else if n == nil {
			return in, httpErrorf(http.StatusBadRequest, "unknown node %s", in.NodeID)
		}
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

// PostBmcEndpoints handles POST /bmc/endpoints.
func (a *Api) PostBmcEndpoints(c echo.Context) error {
	log := echolog.GetLogHandler(c, "PostBmcEndpoints")
	if err := requireBMC(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	in, err := a.readBMCEndpointInput(c, ctx)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the BMC")
	}
	if err := a.requireBMCChanger(c, ctx, log, in.NodeID); err != nil {
		return err
	}
	if !IsManager(c) {
		// the credentials and the poller are a Manager's to assign
		in.CredentialID, in.PollerID = nil, nil
	}
	by, _ := c.Get(XUserEmail).(string)
	id, err := a.ODB.InsertBMCEndpoint(ctx, in, by)
	if errors.Is(err, cdb.ErrBMCDuplicate) {
		return JSONProblemf(c, http.StatusConflict, "the BMC %s is declared already", in.Address)
	} else if err != nil {
		return a.bmcProblem(c, log, err, "cannot declare the BMC")
	}
	a.bmcAudit(c, ctx, log, "bmc.endpoint.create", "BMC %(address)s declared", map[string]any{"address": in.Address, "node_id": in.NodeID})
	return a.bmcEndpointOut(c, ctx, log, id, http.StatusCreated)
}

func (a *Api) bmcEndpointOut(c echo.Context, ctx context.Context, log *slog.Logger, id int64, code int) error {
	e, err := a.ODB.BMCEndpoint(ctx, id)
	if err != nil || e == nil {
		log.Error("cannot read the BMC", logkey.Error, err)
		return JSONProblemf(c, http.StatusInternalServerError, "cannot read the BMC")
	}
	return c.JSON(code, bmcEndpointResponse(*e))
}

// GetBmcEndpoint handles GET /bmc/endpoints/{endpoint_id}.
func (a *Api) GetBmcEndpoint(c echo.Context, endpointID server.InPathBmcEndpointId) error {
	log := echolog.GetLogHandler(c, "GetBmcEndpoint")
	if err := requireBMC(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	e, err := a.visibleBMCEndpoint(c, ctx, log, int64(endpointID))
	if err != nil {
		return err
	}
	scope, err := a.newBMCScope(c, ctx)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the apps of the user")
	}
	d, err := a.bmcDetail(ctx, *e, scope)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the inventory")
	}
	return c.JSON(http.StatusOK, d)
}

// PostBmcEndpoint handles POST /bmc/endpoints/{endpoint_id}.
func (a *Api) PostBmcEndpoint(c echo.Context, endpointID server.InPathBmcEndpointId) error {
	log := echolog.GetLogHandler(c, "PostBmcEndpoint")
	if err := requireBMC(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	e, err := a.visibleBMCEndpoint(c, ctx, log, int64(endpointID))
	if err != nil {
		return err
	}
	if err := a.requireBMCChanger(c, ctx, log, e.NodeID); err != nil {
		return err
	}
	in, err := a.readBMCEndpointInput(c, ctx)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the BMC")
	}
	if in.NodeID != e.NodeID {
		if err := a.requireBMCChanger(c, ctx, log, in.NodeID); err != nil {
			return err
		}
	}
	if !IsManager(c) {
		// the credentials and the poller are a Manager's to assign: kept
		in.CredentialID, in.PollerID = e.CredentialID, e.PollerID
	}
	if err := a.ODB.UpdateBMCEndpoint(ctx, e.ID, in); errors.Is(err, cdb.ErrBMCDuplicate) {
		return JSONProblemf(c, http.StatusConflict, "the BMC %s is declared already", in.Address)
	} else if err != nil {
		return a.bmcProblem(c, log, err, "cannot change the BMC")
	}
	a.bmcAudit(c, ctx, log, "bmc.endpoint.change", "BMC %(address)s changed", map[string]any{"address": in.Address, "node_id": in.NodeID})
	return a.bmcEndpointOut(c, ctx, log, e.ID, http.StatusOK)
}

// DeleteBmcEndpoint handles DELETE /bmc/endpoints/{endpoint_id}.
func (a *Api) DeleteBmcEndpoint(c echo.Context, endpointID server.InPathBmcEndpointId) error {
	log := echolog.GetLogHandler(c, "DeleteBmcEndpoint")
	if err := requireBMC(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	e, err := a.visibleBMCEndpoint(c, ctx, log, int64(endpointID))
	if err != nil {
		return err
	}
	if err := a.requireBMCChanger(c, ctx, log, e.NodeID); err != nil {
		return err
	}
	if _, err := a.ODB.DeleteBMCEndpoint(ctx, e.ID); err != nil {
		return a.bmcProblem(c, log, err, "cannot delete the BMC")
	}
	a.bmcAudit(c, ctx, log, "bmc.endpoint.delete", "BMC %(address)s deleted", map[string]any{"address": e.Address})
	return c.NoContent(http.StatusNoContent)
}

// PostBmcEndpointRefresh handles POST /bmc/endpoints/{endpoint_id}/refresh.
func (a *Api) PostBmcEndpointRefresh(c echo.Context, endpointID server.InPathBmcEndpointId) error {
	log := echolog.GetLogHandler(c, "PostBmcEndpointRefresh")
	if err := requireBMC(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	e, err := a.visibleBMCEndpoint(c, ctx, log, int64(endpointID))
	if err != nil {
		return err
	}
	if err := a.requireBMCChanger(c, ctx, log, e.NodeID); err != nil {
		return err
	}
	if err := a.ODB.RequestBMCRefresh(ctx, e.ID); err != nil {
		return a.bmcProblem(c, log, err, "cannot ask the refresh")
	}
	return a.bmcEndpointOut(c, ctx, log, e.ID, http.StatusOK)
}

// PostBmcEndpointNode handles POST /bmc/endpoints/{endpoint_id}/node.
func (a *Api) PostBmcEndpointNode(c echo.Context, endpointID server.InPathBmcEndpointId) error {
	log := echolog.GetLogHandler(c, "PostBmcEndpointNode")
	if err := requireBMC(c); err != nil {
		return err
	}
	if !IsNodeManager(c) {
		return denyRequest(c, http.StatusForbidden, "NodeManager privilege required")
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	e, err := a.visibleBMCEndpoint(c, ctx, log, int64(endpointID))
	if err != nil {
		return err
	}
	if e.NodeID != "" || e.State != cdb.BMCStateUnmatched {
		return JSONProblemf(c, http.StatusConflict, "the BMC %s is not unmatched: its node is found by serial, or chosen among the candidates", e.Address)
	}
	var body server.BmcNodeInput
	if err := c.Bind(&body); err != nil {
		return JSONProblem(c, http.StatusBadRequest, err.Error())
	}
	nodename, app := strings.TrimSpace(body.Nodename), strings.TrimSpace(body.App)
	if nodename == "" || len(nodename) > 60 || strings.ContainsAny(nodename, " \t\n") {
		return JSONProblemf(c, http.StatusBadRequest, "nodename: a name of at most 60 characters, without spaces")
	}
	if app == "" {
		return JSONProblemf(c, http.StatusBadRequest, "app is required")
	}
	scope, err := a.newBMCScope(c, ctx)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the apps of the user")
	}
	if !scope.seesApp(app) {
		return denyRequest(c, http.StatusForbidden, "you are not responsible for the app %s", app)
	}
	team := ""
	if user := UserInfoFromContext(c); user != nil {
		if userID, err := strconv.ParseInt(user.GetExtensions().Get(xauth.XUserID), 10, 64); err == nil {
			if group, ok, err := a.ODB.UserDefaultGroup(ctx, userID); err == nil && ok {
				team = group
			}
		}
	}
	nodeID := uuid.New().String()
	if err := a.ODB.InsertNode(ctx, nodename, team, app, nodeID, ""); err != nil {
		return a.bmcProblem(c, log, err, "cannot create the node")
	}
	in := cdb.BMCEndpointInput{Address: e.Address, NodeID: nodeID, CredentialID: e.CredentialID, PollerID: e.PollerID, Insecure: e.Insecure}
	if err := a.ODB.UpdateBMCEndpoint(ctx, e.ID, in); err != nil {
		return a.bmcProblem(c, log, err, "cannot attach the BMC")
	}
	if err := a.ODB.RequestBMCRefresh(ctx, e.ID); err != nil {
		return a.bmcProblem(c, log, err, "cannot ask the refresh")
	}
	a.auditLog(c, ctx, log, cdb.LogEntry{Action: "node.add", NodeID: uuidRef(nodeID),
		Fmt:  "node %(nodename)s created for the BMC %(address)s",
		Dict: map[string]any{"nodename": nodename, "app": app, "address": e.Address}})
	a.bmcAudit(c, ctx, log, "bmc.endpoint.change", "BMC %(address)s attached to the node %(node_id)s created",
		map[string]any{"address": e.Address, "node_id": nodeID})
	return a.bmcEndpointOut(c, ctx, log, e.ID, http.StatusCreated)
}

// PostBmcEndpointApply handles POST /bmc/endpoints/{endpoint_id}/apply.
func (a *Api) PostBmcEndpointApply(c echo.Context, endpointID server.InPathBmcEndpointId) error {
	log := echolog.GetLogHandler(c, "PostBmcEndpointApply")
	if err := requireBMC(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	e, err := a.visibleBMCEndpoint(c, ctx, log, int64(endpointID))
	if err != nil {
		return err
	}
	if err := a.requireBMCChanger(c, ctx, log, e.NodeID); err != nil {
		return err
	}
	if e.NodeID == "" {
		return JSONProblemf(c, http.StatusConflict, "the BMC %s has no node", e.Address)
	}
	if e.State == cdb.BMCStateMismatch {
		return JSONProblemf(c, http.StatusConflict, "the BMC %s does not report the serial of its node: %s", e.Address, e.LastError)
	}
	stored, err := a.ODB.BMCInventoryOf(ctx, e.ID)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the inventory")
	} else if stored == nil {
		return JSONProblemf(c, http.StatusConflict, "the BMC %s was not read yet", e.Address)
	}
	inv, err := decodeBMCInventory(stored.Inventory)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the inventory")
	}
	user, _ := c.Get(XUserEmail).(string)
	if _, err := a.applyBMCInventory(ctx, *e, inv, user); err != nil {
		return a.bmcProblem(c, log, err, "cannot apply the changes")
	}
	if err := a.ODB.SetBMCApproved(ctx, e.ID, cdb.BMCStateOK); err != nil {
		return a.bmcProblem(c, log, err, "cannot record the approval")
	}
	if err := a.ODB.Session.NotifyChanges(ctx); err != nil {
		log.Debug("cannot notify changes", logkey.Error, err)
	}
	e, err = a.ODB.BMCEndpoint(ctx, e.ID)
	if err != nil || e == nil {
		return a.bmcProblem(c, log, err, "cannot read the BMC")
	}
	d, err := a.bmcDetail(ctx, *e, nil)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the inventory")
	}
	return c.JSON(http.StatusOK, d)
}

// --- rules

// bmcRules returns the rules of the properties, the defaults overridden by
// those set.
func (a *Api) bmcRules(ctx context.Context) (map[string]bmc.Rule, error) {
	return bmcRulesOf(ctx, a.ODB)
}

func bmcRulesOf(ctx context.Context, odb *cdb.DB) (map[string]bmc.Rule, error) {
	set, err := odb.BMCFieldRules(ctx)
	if err != nil {
		return nil, err
	}
	overrides := map[string]bmc.Rule{}
	for f, r := range set {
		if _, ok := bmc.DefaultRules[f]; ok {
			overrides[f] = bmc.Rule(r)
		}
	}
	return bmc.Rules(overrides)
}

func bmcRuleList(rules map[string]bmc.Rule) server.BmcRuleList {
	fields := make([]string, 0, len(bmc.DefaultRules))
	for f := range bmc.DefaultRules {
		fields = append(fields, f)
	}
	slices.Sort(fields)
	data := make([]server.BmcRule, len(fields))
	for i, f := range fields {
		data[i] = server.BmcRule{Field: f, Rule: server.BmcRuleName(rules[f]), Default: server.BmcRuleName(bmc.DefaultRules[f])}
	}
	return server.BmcRuleList{Data: data}
}

// GetBmcRules handles GET /bmc/rules.
func (a *Api) GetBmcRules(c echo.Context) error {
	log := echolog.GetLogHandler(c, "GetBmcRules")
	if err := requireBMC(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	rules, err := a.bmcRules(ctx)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the rules")
	}
	return c.JSON(http.StatusOK, bmcRuleList(rules))
}

// PutBmcRules handles PUT /bmc/rules.
func (a *Api) PutBmcRules(c echo.Context) error {
	log := echolog.GetLogHandler(c, "PutBmcRules")
	if err := requireBMC(c); err != nil {
		return err
	}
	if err := requireManager(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	var body server.BmcRulesInput
	if err := c.Bind(&body); err != nil {
		return JSONProblem(c, http.StatusBadRequest, err.Error())
	}
	overrides := map[string]bmc.Rule{}
	for f, r := range body.Rules {
		overrides[f] = bmc.Rule(r)
	}
	rules, err := bmc.Rules(overrides)
	if err != nil {
		return JSONProblem(c, http.StatusBadRequest, err.Error())
	}
	set := map[string]string{}
	for f, r := range rules {
		if r != bmc.DefaultRules[f] {
			set[f] = string(r)
		}
	}
	by, _ := c.Get(XUserEmail).(string)
	if err := a.ODB.SetBMCFieldRules(ctx, set, by); err != nil {
		return a.bmcProblem(c, log, err, "cannot set the rules")
	}
	a.bmcAudit(c, ctx, log, "bmc.rules.change", "BMC rules changed: %(rules)s", map[string]any{"rules": set})
	return c.JSON(http.StatusOK, bmcRuleList(rules))
}

// --- inventories and their changes

func decodeBMCInventory(s string) (*bmc.Inventory, error) {
	var in server.BmcInventory
	if err := json.Unmarshal([]byte(s), &in); err != nil {
		return nil, err
	}
	return inventoryFromAPI(in), nil
}

// inventoryFromAPI returns the inventory sent, without the properties a BMC
// does not set.
func inventoryFromAPI(in server.BmcInventory) *bmc.Inventory {
	inv := &bmc.Inventory{Serials: in.Serials, HostName: in.HostName, Fields: map[string]string{}}
	for f, v := range in.Fields {
		if _, ok := bmc.DefaultRules[f]; ok && strings.TrimSpace(v) != "" {
			inv.Fields[f] = strings.TrimSpace(v)
		}
	}
	return inv
}

func inventoryToAPI(inv *bmc.Inventory) server.BmcInventory {
	serials := inv.Serials
	if serials == nil {
		serials = []string{}
	}
	return server.BmcInventory{Serials: serials, HostName: inv.HostName, Fields: inv.Fields}
}

// bmcDetail returns a BMC with its last inventory and the changes it makes
// to its node now.
//
// With a scope, the detail of a BMC of no node or of another server lists the
// candidates: the nodes bearing a serial it reports, those of the scope.
func (a *Api) bmcDetail(ctx context.Context, e cdb.BMCEndpoint, scope *bmcScope) (server.BmcEndpointDetail, error) {
	d := server.BmcEndpointDetail{Endpoint: bmcEndpointResponse(e), Changes: []server.BmcChange{}}
	health, err := a.bmcHealthOf(ctx, e.ID)
	if err != nil {
		return d, err
	}
	d.Health = health
	stored, err := a.ODB.BMCInventoryOf(ctx, e.ID)
	if err != nil || stored == nil {
		return d, err
	}
	inv, err := decodeBMCInventory(stored.Inventory)
	if err != nil {
		return d, err
	}
	out := inventoryToAPI(inv)
	d.Inventory, d.Collected = &out, &stored.Collected
	if e.NodeID == "" || e.State == cdb.BMCStateMismatch {
		if scope == nil {
			return d, nil
		}
		l, err := a.ODB.BMCCandidates(ctx, inv.Serials)
		if err != nil {
			return d, err
		}
		candidates := []server.BmcCandidate{}
		for _, n := range l {
			if n.NodeID != e.NodeID && scope.seesApp(n.App) {
				candidates = append(candidates, server.BmcCandidate{NodeId: n.NodeID, Nodename: n.Nodename, App: n.App,
					Serial: n.Serial, Model: n.Model})
			}
		}
		d.Candidates = &candidates
		return d, nil
	}
	changes, _, err := a.bmcChanges(ctx, e.NodeID, inv)
	if err != nil {
		return d, err
	}
	for _, ch := range changes {
		d.Changes = append(d.Changes, server.BmcChange{Field: ch.Field, From: ch.From, To: ch.To})
	}
	return d, nil
}

// bmcChanges returns the changes the inventory makes to the node by the
// rules, and the properties of the node, nil when it is gone.
func (a *Api) bmcChanges(ctx context.Context, nodeID string, inv *bmc.Inventory) ([]bmc.Change, map[string]any, error) {
	node, err := a.ODB.NodePropsMap(ctx, nodeID, bmc.NodeProps())
	if err != nil || node == nil {
		return nil, node, err
	}
	rules, err := a.bmcRules(ctx)
	if err != nil {
		return nil, node, err
	}
	return bmc.Plan(node, inv, rules), node, nil
}

// applyBMCInventory sets the changes of the inventory on the node of the
// BMC, records the BMC as their source, and logs them as by.
func (a *Api) applyBMCInventory(ctx context.Context, e cdb.BMCEndpoint, inv *bmc.Inventory, by string) ([]bmc.Change, error) {
	changes, node, err := a.bmcChanges(ctx, e.NodeID, inv)
	if err != nil || node == nil || len(changes) == 0 {
		return nil, err
	}
	fields := make(map[string]any, len(changes))
	names := make([]string, len(changes))
	for i, ch := range changes {
		names[i] = ch.Field
		if ch.Field == bmc.FieldPowerSupplyNb {
			n, err := strconv.Atoi(ch.To)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", ch.Field, err)
			}
			fields[ch.Field] = n
			continue
		}
		fields[ch.Field] = ch.To
	}
	err = a.ODB.RunInTx(ctx, nil, func(tx *cdb.DB) error {
		if err := tx.UpdateNodeFields(ctx, e.NodeID, fields); err != nil {
			return err
		}
		return tx.SetNodeFieldSources(ctx, e.NodeID, cdb.FieldSourceBMC, e.Address, names)
	})
	if err != nil {
		return nil, err
	}
	if err := a.ODB.Log(ctx, cdb.LogEntry{
		Action: "node.change", User: by, Level: "info", NodeID: uuidRef(e.NodeID),
		Fmt:  "change properties %(data)s from the BMC %(address)s",
		Dict: map[string]any{"data": fields, "address": e.Address},
	}); err != nil {
		slog.Error("cannot write the audit log", logkey.Error, err)
	}
	return changes, nil
}

// --- the pollers' api

// callerBMCPoller returns the poller of the user, else writes a 403.
func (a *Api) callerBMCPoller(c echo.Context, ctx context.Context, log *slog.Logger) (*cdb.BMCPoller, error) {
	user := UserInfoFromContext(c)
	if user == nil {
		return nil, denyRequest(c, http.StatusUnauthorized, "user authentication required")
	}
	userID, err := strconv.ParseInt(user.GetExtensions().Get(xauth.XUserID), 10, 64)
	if err != nil {
		return nil, denyRequest(c, http.StatusForbidden, "the caller is not the user of a BMC poller")
	}
	p, err := a.ODB.BMCPollerByUserID(ctx, userID)
	if err != nil {
		log.Error("cannot read the poller", logkey.Error, err)
		return nil, denyRequest(c, http.StatusInternalServerError, "cannot read the poller")
	}
	if p == nil {
		return nil, denyRequest(c, http.StatusForbidden, "the caller is not the user of a BMC poller")
	}
	return p, nil
}

// PostBmcPollerHeartbeat handles POST /bmc/poller/heartbeat.
func (a *Api) PostBmcPollerHeartbeat(c echo.Context) error {
	log := echolog.GetLogHandler(c, "PostBmcPollerHeartbeat")
	if err := requireBMC(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	p, err := a.callerBMCPoller(c, ctx, log)
	if err != nil {
		return err
	}
	var body server.BmcHeartbeat
	if err := c.Bind(&body); err != nil {
		return JSONProblem(c, http.StatusBadRequest, err.Error())
	}
	version := ""
	if body.Version != nil {
		version = *body.Version
		if len(version) > 64 {
			version = version[:64]
		}
	}
	if err := a.ODB.TouchBMCPoller(ctx, p.ID, version); err != nil {
		return a.bmcProblem(c, log, err, "cannot record the heartbeat")
	}
	return a.bmcPollerOut(c, ctx, log, p.ID, http.StatusOK)
}

// GetBmcPollerTasks handles GET /bmc/poller/tasks.
func (a *Api) GetBmcPollerTasks(c echo.Context) error {
	log := echolog.GetLogHandler(c, "GetBmcPollerTasks")
	if err := requireBMC(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	p, err := a.callerBMCPoller(c, ctx, log)
	if err != nil {
		return err
	}
	_ = a.ODB.TouchBMCPoller(ctx, p.ID, p.Version)
	l, err := a.ODB.BMCTasks(ctx, p.ID, bmcInterval(), bmcHealthInterval(), bmcEventsInterval())
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot list the tasks")
	}
	creds := map[int64]*cdb.BMCCredential{}
	data := make([]server.BmcTask, 0, len(l))
	for _, task := range l {
		e := task.BMCEndpoint
		t := server.BmcTask{EndpointId: int(e.ID), Address: e.Address, Insecure: e.Insecure,
			Inventory: task.Inventory, Health: task.Health}
		if task.Events {
			since, err := a.ODB.BMCEventCursors(ctx, e.ID)
			if err != nil {
				return a.bmcProblem(c, log, err, "cannot read the events kept")
			}
			from := time.Now().AddDate(0, 0, -bmcEventsFirstDays)
			t.Events, t.EventsSince, t.EventsFrom = &task.Events, &since, &from
		}
		if e.CredentialID != nil {
			cr, ok := creds[*e.CredentialID]
			if !ok {
				if cr, err = a.ODB.BMCCredential(ctx, *e.CredentialID); err != nil {
					return a.bmcProblem(c, log, err, "cannot read the credentials")
				}
				creds[*e.CredentialID] = cr
			}
			if cr != nil {
				t.Username = cr.Username
				if t.Password, err = a.openBMCPassword(cr); err != nil {
					log.Error("cannot open the BMC password", logkey.Error, err)
					_ = a.ODB.SetBMCResult(ctx, e.ID, cdb.BMCStateError, err.Error(), "", e.Approved)
					continue
				}
			}
		}
		data = append(data, t)
	}
	discoveries, err := a.bmcDiscoveryTasks(ctx, p.ID)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot list the discoveries")
	}
	return c.JSON(http.StatusOK, server.BmcTaskList{Data: data, IntervalS: int(bmcInterval() / time.Second),
		HealthIntervalS: int(bmcHealthInterval() / time.Second), EventsIntervalS: int(bmcEventsInterval() / time.Second), Discoveries: discoveries, DiscoveryMax: bmcDiscoveryMax()})
}

// matchBMCNode returns the node of an inventory, the one node bearing one
// of its serials; else "" and the candidates, none or several. The node
// names are not looked at: they are not unique.
func (a *Api) matchBMCNode(ctx context.Context, inv *bmc.Inventory) (string, []cdb.BMCCandidate, error) {
	l, err := a.ODB.BMCCandidates(ctx, inv.Serials)
	if err != nil || len(l) != 1 {
		return "", l, err
	}
	return l[0].NodeID, l, nil
}

// PostBmcPollerTaskResult handles POST /bmc/poller/tasks/{endpoint_id}/result.
func (a *Api) PostBmcPollerTaskResult(c echo.Context, endpointID server.InPathBmcEndpointId) error {
	log := echolog.GetLogHandler(c, "PostBmcPollerTaskResult")
	if err := requireBMC(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	p, err := a.callerBMCPoller(c, ctx, log)
	if err != nil {
		return err
	}
	e, err := a.ODB.BMCEndpoint(ctx, int64(endpointID))
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the BMC")
	}
	if e == nil || e.PollerID == nil || *e.PollerID != p.ID {
		return JSONProblemf(c, http.StatusNotFound, "no BMC %d assigned to the poller %s", endpointID, p.Name)
	}
	var body server.BmcTaskResult
	if err := c.Bind(&body); err != nil {
		return JSONProblem(c, http.StatusBadRequest, err.Error())
	}
	switch {
	case body.Error != nil:
		state := cdb.BMCStateError
		switch body.Error.Kind {
		case "unreachable":
			state = cdb.BMCStateUnreachable
		case "auth_failed":
			state = cdb.BMCStateAuthFailed
		}
		msg := body.Error.Message
		if len(msg) > 2000 {
			msg = msg[:2000]
		}
		if err := a.ODB.SetBMCResult(ctx, e.ID, state, msg, "", e.Approved); err != nil {
			return a.bmcProblem(c, log, err, "cannot record the result")
		}
		// the inventory failed, the health and the events were read all the same
		if body.Health != nil {
			if err := a.recordBMCHealth(ctx, e.ID, *body.Health, "bmc:"+p.Name); err != nil {
				return a.bmcProblem(c, log, err, "cannot record the health")
			}
		}
		if err := a.recordBMCEvents(ctx, log, e.ID, body); err != nil {
			return a.bmcProblem(c, log, err, "cannot record the events")
		}
	case body.Inventory != nil || body.Health != nil || body.Events != nil || body.EventsError != nil:
		if body.Inventory != nil {
			if err := a.recordBMCInventory(ctx, *e, inventoryFromAPI(*body.Inventory), "bmc:"+p.Name); err != nil {
				return a.bmcProblem(c, log, err, "cannot record the inventory")
			}
		}
		if body.Health != nil {
			if err := a.recordBMCHealth(ctx, e.ID, *body.Health, "bmc:"+p.Name); err != nil {
				return a.bmcProblem(c, log, err, "cannot record the health")
			}
		}
		if err := a.recordBMCEvents(ctx, log, e.ID, body); err != nil {
			return a.bmcProblem(c, log, err, "cannot record the events")
		}
	default:
		return JSONProblemf(c, http.StatusBadRequest, "an inventory, a health, events or an error is expected")
	}
	if err := a.ODB.Session.NotifyChanges(ctx); err != nil {
		log.Debug("cannot notify changes", logkey.Error, err)
	}
	return c.NoContent(http.StatusNoContent)
}

// bmcEventLogs are the logs of events kept.
var bmcEventLogs = map[string]bool{bmc.LogIML: true, bmc.LogSEL: true}

// recordBMCEvents keeps the entries of the logs of events a poller read, the
// known logs only, their severity OK unless Warning or Critical, at most 5000,
// on the node the BMC is the controller of now (none for a BMC of another
// server). A read failed is logged, and not tried again before the next
// events interval.
func (a *Api) recordBMCEvents(ctx context.Context, log *slog.Logger, endpointID int64, body server.BmcTaskResult) error {
	if body.Events == nil && body.EventsError == nil {
		return nil
	}
	e, err := a.ODB.BMCEndpoint(ctx, endpointID)
	if err != nil || e == nil {
		return err
	}
	if body.EventsError != nil {
		log.Warn("the logs of events of a BMC were not read", "address", e.Address, logkey.Error, truncate(*body.EventsError, 500))
	}
	nodeID := e.NodeID
	if e.State == cdb.BMCStateMismatch {
		nodeID = ""
	}
	var events []cdb.BMCEvent
	if body.Events != nil {
		for _, in := range *body.Events {
			if !bmcEventLogs[in.Log] || in.EntryId == "" || len(events) >= 5000 {
				continue
			}
			ev := cdb.BMCEvent{Log: in.Log, EntryID: truncate(in.EntryId, 64), Created: in.Created, Severity: bmc.HealthOK,
				MessageID: truncate(derefString(in.MessageId), 128), Message: truncate(derefString(in.Message), 1024),
				Sensor: truncate(derefString(in.Sensor), 64), Repaired: in.Repaired != nil && *in.Repaired}
			if in.Severity == bmc.HealthWarning || in.Severity == bmc.HealthCritical {
				ev.Severity = in.Severity
			}
			events = append(events, ev)
		}
	}
	_, err = a.ODB.InsertBMCEvents(ctx, endpointID, nodeID, events)
	return err
}

// GetBmcEvents handles GET /bmc/events, a list as the others.
func (a *Api) GetBmcEvents(c echo.Context, params server.GetBmcEventsParams) error {
	if err := requireBMC(c); err != nil {
		return err
	}
	return a.handleList(c, "GetBmcEvents", "bmc_event", listEndpointParams{
		props: params.Props, limit: params.Limit, offset: params.Offset,
		meta: params.Meta, stats: params.Stats, orderby: params.Orderby, groupby: params.Groupby,
		filter: params.Filter,
	}, func(ctx context.Context, p cdb.ListParams) ([]map[string]any, error) {
		return a.ODB.GetBMCEventsList(ctx, p)
	})
}

// bmcHealthValues are the health values kept, the others (Unknown, empty)
// dropped with their component.
var bmcHealthValues = map[string]bool{bmc.HealthOK: true, bmc.HealthWarning: true, bmc.HealthCritical: true}

// recordBMCHealth stores the health of the components of a BMC, checked: the
// known values only, at most 1000 components, the rollup computed again; and
// logs on the node of the BMC the changes of health, by.
func (a *Api) recordBMCHealth(ctx context.Context, endpointID int64, in server.BmcHealth, by string) error {
	h := server.BmcHealth{Rollup: bmc.HealthOK, Components: make([]server.BmcHealthComponent, 0, len(in.Components))}
	rank := map[string]int{bmc.HealthOK: 0, bmc.HealthWarning: 1, bmc.HealthCritical: 2}
	for _, cp := range in.Components {
		if !bmcHealthValues[cp.Health] || len(h.Components) >= 1000 {
			continue
		}
		cp.Kind, cp.Name, cp.Path, cp.State = truncate(cp.Kind, 32), truncate(cp.Name, 128), truncate(cp.Path, 255), truncate(cp.State, 32)
		h.Components = append(h.Components, cp)
		if rank[cp.Health] > rank[h.Rollup] {
			h.Rollup = cp.Health
		}
	}
	b, err := json.Marshal(h)
	if err != nil {
		return err
	}
	previous, err := a.bmcHealthOf(ctx, endpointID)
	if err != nil {
		return err
	}
	if err := a.ODB.SetBMCHealth(ctx, endpointID, h.Rollup, string(b)); err != nil {
		return err
	}
	return a.logBMCHealthChanges(ctx, endpointID, previous, h, by)
}

// logBMCHealthChanges writes in the log of the node of a BMC the components
// whose health changed since the previous read, previous nil when none: the
// degraded ones only at the first read, and those degraded no longer
// reported. Error for a Critical one, warning for a Warning one, info for
// a repair. None for a BMC of no node, or of another server.
func (a *Api) logBMCHealthChanges(ctx context.Context, endpointID int64, previous *server.BmcHealth, h server.BmcHealth, by string) error {
	e, err := a.ODB.BMCEndpoint(ctx, endpointID)
	if err != nil || e == nil || e.NodeID == "" || e.State == cdb.BMCStateMismatch || e.State == cdb.BMCStateUnmatched ||
		e.State == cdb.BMCStateAmbiguous {
		return err
	}
	before := map[string]server.BmcHealthComponent{}
	if previous != nil {
		for _, cp := range previous.Components {
			before[cp.Path] = cp
		}
	}
	level := map[string]string{bmc.HealthCritical: "error", bmc.HealthWarning: "warning", bmc.HealthOK: "info"}
	write := func(cp server.BmcHealthComponent, health, was string) error {
		l, ok := level[health]
		if !ok {
			l = "info"
		}
		return a.ODB.Log(ctx, cdb.LogEntry{
			Action: "node.hardware", User: by, Level: l, NodeID: uuidRef(e.NodeID),
			Fmt: "the %(kind)s %(name)s is %(health)s, was %(previous)s, says the BMC %(address)s",
			Dict: map[string]any{"kind": strings.ReplaceAll(cp.Kind, "_", " "), "name": cp.Name, "health": health,
				"previous": was, "address": e.Address, "path": cp.Path},
		})
	}
	for _, cp := range h.Components {
		old, known := before[cp.Path]
		delete(before, cp.Path)
		switch {
		case known && old.Health == cp.Health:
		case !known && cp.Health == bmc.HealthOK:
			// a component OK at the first read, or new and OK: nothing to tell
		case !known:
			if err := write(cp, cp.Health, "not reported"); err != nil {
				return err
			}
		default:
			if err := write(cp, cp.Health, old.Health); err != nil {
				return err
			}
		}
	}
	for _, old := range before {
		if old.Health != bmc.HealthOK {
			if err := write(old, "not reported", old.Health); err != nil {
				return err
			}
		}
	}
	return nil
}

// truncate cuts s at n bytes at most, at the start of a character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// bmcHealthOf returns the last health of the components of a BMC, nil when
// none read.
func (a *Api) bmcHealthOf(ctx context.Context, endpointID int64) (*server.BmcHealth, error) {
	stored, err := a.ODB.BMCHealthOf(ctx, endpointID)
	if err != nil || stored == nil {
		return nil, err
	}
	var h server.BmcHealth
	if err := json.Unmarshal([]byte(stored.Components), &h); err != nil {
		return nil, err
	}
	return &h, nil
}

// recordBMCInventory stores the inventory of the BMC, finds its node, checks
// the serial, and applies the changes once approved.
func (a *Api) recordBMCInventory(ctx context.Context, e cdb.BMCEndpoint, inv *bmc.Inventory, by string) error {
	raw, err := json.Marshal(inventoryToAPI(inv))
	if err != nil {
		return err
	}
	nodeID := e.NodeID
	var node map[string]any
	if nodeID != "" {
		if node, err = a.ODB.NodePropsMap(ctx, nodeID, []string{"node_id", bmc.FieldSerial}); err != nil {
			return err
		} else if node == nil {
			// the node was deleted: find it again
			nodeID = ""
		}
	}
	var candidates []cdb.BMCCandidate
	if nodeID == "" {
		if nodeID, candidates, err = a.matchBMCNode(ctx, inv); err != nil {
			return err
		}
	}
	if err := a.ODB.SetBMCInventory(ctx, e.ID, nodeID, string(raw)); err != nil {
		return err
	}
	if nodeID == "" && len(candidates) > 1 {
		names := make([]string, len(candidates))
		for i, n := range candidates {
			names[i] = fmt.Sprintf("%s (%s, %s)", n.Nodename, n.App, n.NodeID)
		}
		return a.ODB.SetBMCResult(ctx, e.ID, cdb.BMCStateAmbiguous,
			fmt.Sprintf("several nodes have the serials %v: %s", inv.Serials, strings.Join(names, ", ")), "", e.Approved)
	}
	if nodeID == "" {
		return a.ODB.SetBMCResult(ctx, e.ID, cdb.BMCStateUnmatched,
			fmt.Sprintf("no node has the serials %v", inv.Serials), "", e.Approved)
	}
	if node == nil {
		if node, err = a.ODB.NodePropsMap(ctx, nodeID, []string{"node_id", bmc.FieldSerial}); err != nil {
			return err
		}
	}
	if serial, _ := node[bmc.FieldSerial].(string); serial != "" && !slices.ContainsFunc(inv.Serials, func(s string) bool { return strings.EqualFold(s, serial) }) {
		return a.ODB.SetBMCResult(ctx, e.ID, cdb.BMCStateMismatch,
			fmt.Sprintf("the BMC reports the serials %v, the node has %s", inv.Serials, serial), nodeID, e.Approved)
	}
	e.NodeID = nodeID
	if e.Approved {
		if _, err := a.applyBMCInventory(ctx, e, inv, by); err != nil {
			return err
		}
		return a.ODB.SetBMCResult(ctx, e.ID, cdb.BMCStateOK, "", nodeID, true)
	}
	changes, _, err := a.bmcChanges(ctx, nodeID, inv)
	if err != nil {
		return err
	}
	if len(changes) == 0 {
		// nothing to approve
		return a.ODB.SetBMCResult(ctx, e.ID, cdb.BMCStateOK, "", nodeID, true)
	}
	return a.ODB.SetBMCResult(ctx, e.ID, cdb.BMCStatePending, "", nodeID, false)
}

// --- nodes

func (a *Api) visibleNodeForBMC(c echo.Context, ctx context.Context, log *slog.Logger, nodeID string) error {
	node, err := a.ODB.NodeByNodeID(ctx, nodeID)
	if err != nil {
		log.Error("cannot read the node", logkey.Error, err)
		return denyRequest(c, http.StatusInternalServerError, "cannot read the node")
	}
	if node == nil {
		return denyRequest(c, http.StatusNotFound, "node %s not found", nodeID)
	}
	return a.requireNodeVisible(c, log, node)
}

// GetNodeBmc handles GET /nodes/{node_id}/bmc.
func (a *Api) GetNodeBmc(c echo.Context, nodeID server.InPathNodeId) error {
	log := echolog.GetLogHandler(c, "GetNodeBmc")
	if err := requireBMC(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	if err := a.visibleNodeForBMC(c, ctx, log, nodeID); err != nil {
		return err
	}
	l, err := a.ODB.BMCEndpointsOfNode(ctx, nodeID)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot list the BMC")
	}
	data := make([]server.BmcEndpointDetail, 0, len(l))
	for _, e := range l {
		d, err := a.bmcDetail(ctx, e, nil)
		if err != nil {
			return a.bmcProblem(c, log, err, "cannot read the inventory")
		}
		data = append(data, d)
	}
	return c.JSON(http.StatusOK, server.BmcEndpointDetailList{Data: data})
}

// bmcOwnedFields returns the properties of the node a BMC owns, by property:
// their rule is owned and an approved BMC of the node, its node confirmed,
// reports them in its last inventory, so that it sets them back at its next
// collect. None when the BMC integration is disabled.
func bmcOwnedFields(ctx context.Context, odb *cdb.DB, nodeID string) (map[string]server.NodeFieldOwner, error) {
	owned := map[string]server.NodeFieldOwner{}
	if !viper.GetBool("bmc.enable") {
		return owned, nil
	}
	endpoints, err := odb.BMCEndpointsOfNode(ctx, nodeID)
	if err != nil || len(endpoints) == 0 {
		return owned, err
	}
	rules, err := bmcRulesOf(ctx, odb)
	if err != nil {
		return nil, err
	}
	for _, e := range endpoints {
		if !e.Approved || e.State == cdb.BMCStateMismatch {
			continue
		}
		stored, err := odb.BMCInventoryOf(ctx, e.ID)
		if err != nil {
			return nil, err
		}
		if stored == nil {
			continue
		}
		inv, err := decodeBMCInventory(stored.Inventory)
		if err != nil {
			return nil, err
		}
		for f, v := range inv.Fields {
			if _, done := owned[f]; !done && rules[f] == bmc.RuleOwned {
				owned[f] = server.NodeFieldOwner{Field: f, Address: e.Address, Value: v}
			}
		}
	}
	return owned, nil
}

// checkBMCOwnedFields refuses a user to change a property a BMC owns, which the
// BMC would set back at its next collect: the value the BMC reports is
// accepted, for a client sending all the properties.
func checkBMCOwnedFields(c echo.Context, ctx context.Context, odb *cdb.DB, nodeID string, fields map[string]any) (bool, error) {
	owned, err := bmcOwnedFields(ctx, odb, nodeID)
	if err != nil {
		return false, err
	}
	for f, v := range fields {
		o, ok := owned[f]
		if !ok || strings.TrimSpace(fmt.Sprint(v)) == o.Value {
			continue
		}
		return true, denyRequest(c, http.StatusConflict,
			"%s is set by the BMC %s: a Manager can change its rule to fill or off to edit it", f, o.Address)
	}
	return false, nil
}

// GetNodeFieldSources handles GET /nodes/{node_id}/field_sources.
func (a *Api) GetNodeFieldSources(c echo.Context, nodeID server.InPathNodeId) error {
	log := echolog.GetLogHandler(c, "GetNodeFieldSources")
	if err := requireUserAuth(c); err != nil {
		return err
	}
	ctx, cancel := bmcCtx(c, a)
	defer cancel()
	if err := a.visibleNodeForBMC(c, ctx, log, nodeID); err != nil {
		return err
	}
	l, err := a.ODB.NodeFieldSources(ctx, nodeID)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the sources")
	}
	data := make([]server.NodeFieldSource, len(l))
	for i, s := range l {
		data[i] = server.NodeFieldSource{Field: s.Field, Source: server.NodeFieldSourceSource(s.Source), Detail: s.Detail, Updated: s.Updated}
	}
	owned, err := bmcOwnedFields(ctx, a.ODB, nodeID)
	if err != nil {
		return a.bmcProblem(c, log, err, "cannot read the properties the BMC owns")
	}
	ownedList := make([]server.NodeFieldOwner, 0, len(owned))
	for _, o := range owned {
		ownedList = append(ownedList, o)
	}
	slices.SortFunc(ownedList, func(x, y server.NodeFieldOwner) int { return strings.Compare(x.Field, y.Field) })
	return c.JSON(http.StatusOK, server.NodeFieldSourceList{Data: data, Owned: ownedList})
}

// --- helpers

// bmcProblem writes the problem of err: its status for an httpError, a 500
// logged otherwise.
func (a *Api) bmcProblem(c echo.Context, log *slog.Logger, err error, what string) error {
	var he *httpError
	if errors.As(err, &he) {
		return httpProblem(c, err)
	}
	if errors.Is(err, errRequestDenied) {
		return err
	}
	log.Error(what, logkey.Error, err)
	return JSONProblemf(c, http.StatusInternalServerError, "%s", what)
}

func (a *Api) bmcAudit(c echo.Context, ctx context.Context, log *slog.Logger, action, format string, dict map[string]any) {
	a.auditLog(c, ctx, log, cdb.LogEntry{Action: action, Fmt: format, Dict: dict})
	if err := a.ODB.Session.NotifyChanges(ctx); err != nil {
		log.Debug("cannot notify changes", logkey.Error, err)
	}
}
