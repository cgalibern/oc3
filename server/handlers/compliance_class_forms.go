package serverhandlers

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"sort"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/opensvc/oc3/cdb"
	"github.com/opensvc/oc3/compobj"
	"github.com/opensvc/oc3/util/logkey"
)

// The forms of the compliance classes are written from the classes: the form
// of type "Compliance object" named after a class, which the designer lists
// as a class of the variables and renders to edit their value, and the forms
// it embeds. They replace the forms of the same name, the historical ones
// included: a class and its form never differ.

// classFormsAuthor signs the forms written from the classes, and their
// revisions.
var classFormsAuthor = formCaller{name: "compliance classes"}

// SyncClassForms writes the forms of the builtin classes and of the classes of
// the collector, at the start of the server: an upgrade of the collector
// brings new classes, or changes the arguments of a class. It retries a few
// times while the database is not ready.
func (a *Api) SyncClassForms(ctx context.Context) {
	log := slog.With(logkey.Handler, "SyncClassForms")
	for attempt := 1; ; attempt++ {
		n, err := a.syncAllClassForms(ctx, log)
		if err == nil {
			log.Info("forms of the compliance classes synchronized", "changed", n)
			return
		}
		if attempt == 10 {
			log.Error("cannot synchronize the forms of the compliance classes", logkey.Error, err)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

func (a *Api) syncAllClassForms(ctx context.Context, log *slog.Logger) (int, error) {
	infos, err := builtinClasses()
	if err != nil {
		return 0, err
	}
	sources, err := compModules().ClassSources("")
	if err != nil {
		return 0, err
	}
	usable, _ := compobj.Usable(sources)
	for name, i := range usable {
		infos[name] = i
	}
	names := make([]string, 0, len(infos))
	for n := range infos {
		names = append(names, n)
	}
	sort.Strings(names)
	changed := 0
	for _, n := range names {
		c, err := a.syncClassForm(ctx, log, infos[n])
		if err != nil {
			return changed, fmt.Errorf("class %s: %w", n, err)
		}
		changed += c
	}
	if changed > 0 {
		a.formNotify(ctx, log)
	}
	return changed, nil
}

// syncClassForm writes the forms of a class that differ from those of the
// database, and returns how many it wrote.
func (a *Api) syncClassForm(ctx context.Context, log *slog.Logger, info *compobj.Info) (int, error) {
	changed := 0
	for _, f := range compobj.Forms(info) {
		b, err := yaml.Marshal(f.Definition)
		if err != nil {
			return changed, err
		}
		content := string(b)
		id, exists, err := a.ODB.FormIDByName(ctx, f.Name)
		if err != nil {
			return changed, err
		}
		if !exists {
			id, err = a.ODB.InsertForm(ctx, map[string]any{
				"form_name":    f.Name,
				"form_type":    f.Type,
				"form_folder":  compobj.FormFolder,
				"form_yaml":    content,
				"form_author":  classFormsAuthor.name,
				"form_created": time.Now().Format(time.DateTime),
			})
			if err != nil {
				return changed, err
			}
			a.formCommit(log, id, content, classFormsAuthor)
			a.classFormLog(ctx, log, "form.add", "Form %(form_name)s added from the compliance class %(class)s", f.Name, info.Class)
			changed++
			continue
		}
		form, err := a.ODB.FormByID(ctx, id)
		if err != nil || form == nil {
			return changed, fmt.Errorf("read the form %s: %w", f.Name, err)
		}
		if form.Type == f.Type && form.Folder == compobj.FormFolder && sameYaml(form.Yaml, content) {
			continue
		}
		if err := a.ODB.UpdateForm(ctx, id, map[string]any{
			"form_type":   f.Type,
			"form_folder": compobj.FormFolder,
			"form_yaml":   content,
		}); err != nil {
			return changed, err
		}
		a.formCommit(log, id, content, classFormsAuthor)
		a.classFormLog(ctx, log, "form.change", "Form %(form_name)s written from the compliance class %(class)s", f.Name, info.Class)
		changed++
	}
	return changed, nil
}

// sameYaml tells two yaml documents hold the same data, whatever their
// layout.
func sameYaml(a, b string) bool {
	var va, vb any
	if yaml.Unmarshal([]byte(a), &va) != nil || yaml.Unmarshal([]byte(b), &vb) != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

func (a *Api) classFormLog(ctx context.Context, log *slog.Logger, action, format, form, class string) {
	if err := a.ODB.Log(ctx, cdb.LogEntry{
		Action: action, User: classFormsAuthor.name, Fmt: format, Level: "info",
		Dict: map[string]any{"form_name": form, "class": class},
	}); err != nil {
		log.Warn("cannot write the audit log", logkey.Error, err)
	}
}

// deleteClassForms removes the forms of a class of the collector removed, but
// when a builtin class has its name: its form is the builtin one.
func (a *Api) deleteClassForms(ctx context.Context, log *slog.Logger, class string) {
	if compobj.IsBuiltin(class) {
		return
	}
	prefix := class + "."
	rows, err := a.ODB.FormNamesLike(ctx, class, prefix)
	if err != nil {
		log.Warn("cannot list the forms of the class", "class", class, logkey.Error, err)
		return
	}
	for _, r := range rows {
		if err := a.ODB.DeleteForm(ctx, r); err != nil {
			log.Warn("cannot remove the form of the class", "class", class, logkey.Error, err)
			continue
		}
	}
	if len(rows) > 0 {
		a.formNotify(ctx, log)
	}
}
