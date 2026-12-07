package serverhandlers

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/labstack/echo/v4"

	"github.com/opensvc/oc3/compobj"
	"github.com/opensvc/oc3/server"
	"github.com/opensvc/oc3/util/echolog"
	"github.com/opensvc/oc3/util/git"
	"github.com/opensvc/oc3/util/logkey"
)

// The classes of the compliance objects: the builtin ones, read only, and
// those of the collector, written in the class editor and kept in the
// modules repository. A class of the collector is saved when it loads,
// takes no name of another class, and passes its tests on mock hosts.

func toComplianceClass(i *compobj.Info, builtin bool) server.ComplianceClass {
	c := server.ComplianceClass{
		Name:        i.Class,
		Builtin:     builtin,
		Aliases:     i.Aliases,
		Prefix:      i.Prefix,
		Description: i.Description,
		Fixable:     i.Fixable,
	}
	if c.Aliases == nil {
		c.Aliases = []string{}
	}
	return c
}

func strPtr(s string) *string { return &s }

// classTestsTimeout bounds the tests of a class, all of them: a class may
// loop, each test being bounded by compobj.TestTimeout.
const classTestsTimeout = 60 * time.Second

// builtinClasses returns what the builtin classes say of themselves, by name.
func builtinClasses() (map[string]*compobj.Info, error) {
	e := &compobj.Engine{Host: compobj.NewMockHost(), Classes: compobj.Builtin}
	names, err := e.List()
	if err != nil {
		return nil, err
	}
	out := make(map[string]*compobj.Info, len(names))
	for _, n := range names {
		i, err := e.Info(n)
		if err != nil {
			return nil, fmt.Errorf("builtin class %s: %w", n, err)
		}
		out[n] = i
	}
	return out, nil
}

// GetComplianceClasses handles GET /compliance/classes.
func (a *Api) GetComplianceClasses(c echo.Context) error {
	log := echolog.GetLogHandler(c, "GetComplianceClasses")
	if err := requireUserOrNode(c); err != nil {
		return httpProblem(c, err)
	}
	builtin, err := builtinClasses()
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the builtin classes", err))
	}
	m := compModules()
	custom, err := m.Classes()
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot list the compliance classes", err))
	}
	sources, err := m.ClassSources("")
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the compliance classes", err))
	}
	usable, skipped := compobj.Usable(sources)
	data := make([]server.ComplianceClass, 0, len(builtin)+len(custom))
	for _, i := range builtin {
		data = append(data, toComplianceClass(i, true))
	}
	for _, cl := range custom {
		var out server.ComplianceClass
		if i, ok := usable[cl.Name]; ok {
			out = toComplianceClass(i, false)
		} else {
			out = server.ComplianceClass{Name: cl.Name, Aliases: []string{}, Error: strPtr(skipped[cl.Name])}
		}
		out.Changed = toComplianceModuleCommit(cl.Changed)
		data = append(data, out)
	}
	sortClasses(data)
	return c.JSON(http.StatusOK, server.ComplianceClassList{Data: data})
}

func sortClasses(l []server.ComplianceClass) {
	sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name })
}

// GetComplianceClass handles GET /compliance/classes/{name}.
func (a *Api) GetComplianceClass(c echo.Context, name string) error {
	log := echolog.GetLogHandler(c, "GetComplianceClass")
	if err := requireUserOrNode(c); err != nil {
		return httpProblem(c, err)
	}
	if compobj.ValidClassName(name) && compobj.IsBuiltin(name) && compobj.BuiltinNames()[name] == name {
		src, err := fs.ReadFile(compobj.Builtin, name+".lua")
		if err != nil {
			return httpProblem(c, httpInternal(log, "cannot read the builtin class", err))
		}
		i, err := compobj.Load(name+".lua", src, compobj.Builtin)
		if err != nil {
			return httpProblem(c, httpInternal(log, "cannot load the builtin class", err))
		}
		return c.JSON(http.StatusOK, classDetail(i, true, src, nil))
	}
	return a.customClassDetail(c, log, http.StatusOK, name)
}

func classDetail(i *compobj.Info, builtin bool, src []byte, d *git.ClassDetail) server.ComplianceClassDetail {
	cl := toComplianceClass(i, builtin)
	out := server.ComplianceClassDetail{
		Name:        cl.Name,
		Builtin:     cl.Builtin,
		Aliases:     cl.Aliases,
		Prefix:      cl.Prefix,
		Description: cl.Description,
		Fixable:     cl.Fixable,
		Example:     i.Example,
		Form:        i.Form,
		Source:      string(src),
		History:     []server.ComplianceModuleCommit{},
	}
	if d != nil {
		out.Revision = d.Revision
		out.Changed = toComplianceModuleCommit(d.Changed)
		for k := range d.History {
			out.History = append(out.History, *toComplianceModuleCommit(&d.History[k]))
		}
	}
	return out
}

// customClassDetail answers the class of the collector name: what it says
// of itself when the archive brings it, why not otherwise.
func (a *Api) customClassDetail(c echo.Context, log *slog.Logger, status int, name string) error {
	m := compModules()
	d, err := m.Class(name)
	if errors.Is(err, git.ErrClassNotFound) {
		return httpProblem(c, httpErrorf(http.StatusNotFound, "no compliance class named %s", name))
	} else if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the compliance class", err))
	}
	sources, err := m.ClassSources("")
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the compliance classes", err))
	}
	usable, skipped := compobj.Usable(sources)
	i, ok := usable[name]
	if !ok {
		out := classDetail(&compobj.Info{Class: name}, false, d.Source, d)
		out.Error = strPtr(skipped[name])
		return c.JSON(status, out)
	}
	return c.JSON(status, classDetail(i, false, d.Source, d))
}

// classReport returns the report of a class tested.
func classReport(rep compobj.ClassReport) server.ComplianceClassTestReport {
	out := server.ComplianceClassTestReport{Ok: rep.OK(), Tests: make([]server.ComplianceClassTestResult, len(rep.Tests))}
	if rep.Error != "" {
		out.Error = strPtr(rep.Error)
	} else if len(rep.Tests) == 0 {
		out.Error = strPtr("the class has no tests")
	}
	if rep.Info != nil {
		cl := toComplianceClass(rep.Info, false)
		out.Class = &cl
	}
	for k, t := range rep.Tests {
		out.Tests[k] = server.ComplianceClassTestResult{Name: t.Name, Ok: t.OK, Got: t.Got, Output: t.Output}
		if len(t.Failures) > 0 {
			f := t.Failures
			out.Tests[k].Failures = &f
		}
	}
	return out
}

// PostComplianceClassesTest handles POST /compliance/classes_test.
func (a *Api) PostComplianceClassesTest(c echo.Context) error {
	log := echolog.GetLogHandler(c, "PostComplianceClassesTest")
	if err := checkCompManager(c); err != nil {
		return httpProblem(c, err)
	}
	var body server.ComplianceClassTest
	if err := c.Bind(&body); err != nil {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "invalid request body: %s", err))
	}
	if len(body.Source) > git.MaxClassSize {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "the class is larger than the %d bytes allowed", git.MaxClassSize))
	}
	ctx, cancel := context.WithTimeout(c.Request().Context(), classTestsTimeout)
	defer cancel()
	// A builtin class: its tests, as it is shipped, its name its own.
	if compobj.BuiltinNames()[body.Name] == body.Name {
		return c.JSON(http.StatusOK, classReport(compobj.TestBuiltin(ctx, body.Name, []byte(body.Source))))
	}
	others, err := compModules().ClassSources("")
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the compliance classes", err))
	}
	delete(others, body.Name)
	return c.JSON(http.StatusOK, classReport(compobj.TestClass(ctx, body.Name, []byte(body.Source), others)))
}

// classCheck refuses a class that does not load, takes the name of another
// class or fails a test.
func classCheck(ctx context.Context, name string, src []byte) git.ClassCheck {
	return func(others map[string][]byte) error {
		ctx, cancel := context.WithTimeout(ctx, classTestsTimeout)
		defer cancel()
		rep := compobj.TestClass(ctx, name, src, others)
		switch {
		case rep.Error != "":
			return httpErrorf(http.StatusBadRequest, "%s", rep.Error)
		case len(rep.Tests) == 0:
			return httpErrorf(http.StatusBadRequest, "the class has no tests")
		case !rep.OK():
			failed := rep.Failed()
			return httpErrorf(http.StatusBadRequest, "%d of the %d tests of the class fail: %s",
				len(failed), len(rep.Tests), strings.Join(failed, ", "))
		}
		return nil
	}
}

// classWriteError answers an error of a change of a class.
func classWriteError(c echo.Context, log *slog.Logger, name string, err error) error {
	var he *httpError
	switch {
	case errors.As(err, &he):
		return httpProblem(c, err)
	case errors.Is(err, git.ErrInvalidModule):
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "%s", strings.TrimPrefix(err.Error(), git.ErrInvalidModule.Error()+": ")))
	case errors.Is(err, git.ErrClassNotFound):
		return httpProblem(c, httpErrorf(http.StatusNotFound, "no compliance class named %s", name))
	case errors.Is(err, git.ErrClassExists):
		return httpProblem(c, httpErrorf(http.StatusConflict, "a compliance class named %s exists", name))
	case errors.Is(err, git.ErrModulesChanged):
		return httpProblem(c, httpErrorf(http.StatusConflict, "the compliance modules changed meanwhile, try again"))
	case errors.Is(err, git.ErrClassStale):
		return httpProblem(c, httpErrorf(http.StatusPreconditionFailed, "the class %s changed since it was read: reload it", name))
	default:
		return httpProblem(c, httpInternal(log, "cannot change the compliance class", err))
	}
}

// PostComplianceClasses handles POST /compliance/classes.
func (a *Api) PostComplianceClasses(c echo.Context) error {
	log := echolog.GetLogHandler(c, "PostComplianceClasses")
	if err := checkCompManager(c); err != nil {
		return httpProblem(c, err)
	}
	var body server.ComplianceClassCreate
	if err := c.Bind(&body); err != nil {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "invalid request body: %s", err))
	}
	if compobj.IsBuiltin(body.Name) {
		return httpProblem(c, httpErrorf(http.StatusConflict, "%s is a name of the builtin class %s: copy it under another name",
			body.Name, compobj.BuiltinNames()[body.Name]))
	}
	author, err := a.moduleAuthor(c)
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the user", err))
	}
	src := []byte(body.Source)
	if _, err := compModules().PutClass(body.Name, "", src, author, messageOr(body.Message, "add the class "+body.Name), classCheck(c.Request().Context(), body.Name, src)); err != nil {
		return classWriteError(c, log, body.Name, err)
	}
	a.moduleAudit(c, log, "compliance.class.add", "added compliance class %(class)s", map[string]any{"class": body.Name})
	a.writeClassForms(c.Request().Context(), log, body.Name, src)
	return a.customClassDetail(c, log, http.StatusCreated, body.Name)
}

// PutComplianceClass handles PUT /compliance/classes/{name}.
func (a *Api) PutComplianceClass(c echo.Context, name string) error {
	log := echolog.GetLogHandler(c, "PutComplianceClass")
	if err := checkCompManager(c); err != nil {
		return httpProblem(c, err)
	}
	if compobj.IsBuiltin(name) {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "%s is a builtin class: copy it under another name to change it", name))
	}
	var body server.ComplianceClassWrite
	if err := c.Bind(&body); err != nil {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "invalid request body: %s", err))
	}
	if body.Base == "" {
		return httpProblem(c, httpErrorf(http.StatusBadRequest, "base is mandatory: the last commit of the class as read"))
	}
	author, err := a.moduleAuthor(c)
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the user", err))
	}
	src := []byte(body.Source)
	if _, err := compModules().PutClass(name, body.Base, src, author, messageOr(body.Message, "update the class "+name), classCheck(c.Request().Context(), name, src)); err != nil {
		return classWriteError(c, log, name, err)
	}
	a.moduleAudit(c, log, "compliance.class.update", "updated compliance class %(class)s", map[string]any{"class": name})
	a.writeClassForms(c.Request().Context(), log, name, src)
	return a.customClassDetail(c, log, http.StatusOK, name)
}

// DeleteComplianceClass handles DELETE /compliance/classes/{name}.
func (a *Api) DeleteComplianceClass(c echo.Context, name string, params server.DeleteComplianceClassParams) error {
	log := echolog.GetLogHandler(c, "DeleteComplianceClass")
	if err := checkCompManager(c); err != nil {
		return httpProblem(c, err)
	}
	if compobj.IsBuiltin(name) && compobj.BuiltinNames()[name] == name {
		if _, err := compModules().Class(name); errors.Is(err, git.ErrClassNotFound) {
			return httpProblem(c, httpErrorf(http.StatusBadRequest, "%s is a builtin class, not to be removed", name))
		}
	}
	author, err := a.moduleAuthor(c)
	if err != nil {
		return httpProblem(c, httpInternal(log, "cannot read the user", err))
	}
	if err := compModules().DeleteClass(name, params.Base, author, messageOr(params.Message, "remove the class "+name)); err != nil {
		return classWriteError(c, log, name, err)
	}
	a.moduleAudit(c, log, "compliance.class.delete", "removed compliance class %(class)s", map[string]any{"class": name})
	a.deleteClassForms(c.Request().Context(), log, name)
	return c.NoContent(http.StatusNoContent)
}

// writeClassForms writes the forms of a class of the collector saved: a
// failure is logged, the class saved all the same.
func (a *Api) writeClassForms(ctx context.Context, log *slog.Logger, name string, src []byte) {
	info, err := compobj.Load(name+".lua", src, compobj.Builtin)
	if err != nil {
		log.Warn("cannot load the class for its form", "class", name, logkey.Error, err)
		return
	}
	n, err := a.syncClassForm(ctx, log, info)
	if err != nil {
		log.Warn("cannot write the form of the class", "class", name, logkey.Error, err)
		return
	}
	if n > 0 {
		a.formNotify(ctx, log)
	}
}
