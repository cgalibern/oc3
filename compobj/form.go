package compobj

import (
	"sort"
	"strings"
)

// The rules of a class are edited in the collector with a form of type
// "Compliance object" named after the class: the designer lists those forms
// as the classes of the variables, and renders the form of a variable to
// edit its value. A class describes its form itself, in its form field; the
// collector writes the forms from them, so that a class and its form never
// differ.

// FormFolder is the folder of the forms of the compliance classes.
const FormFolder = "/compliance"

// The types of the forms written for a class.
const (
	// FormTypeObject is the type of the form of a class: the designer lists
	// the forms of this type as the classes of the variables.
	FormTypeObject = "obj"
	// FormTypeEmbedded is the type of a form a form of a class embeds, the
	// inputs of an argument holding a list of dicts: of the type of the forms
	// of the classes, read by every user as they are, but not a class, its
	// output writing no compliance variable.
	FormTypeEmbedded = "obj"
)

// ClassForm is a form of the collector a class edits its rules with.
type ClassForm struct {
	Name       string
	Type       string
	Definition map[string]any
}

// Forms returns the forms of a class: the form named after the class, and
// one embedded form an argument holding inputs of its own, named
// <class>.<argument>. A class without inputs gets no form.
func Forms(i *Info) []ClassForm {
	form, _ := i.Form.(map[string]any)
	inputs, _ := form["inputs"].([]any)
	if len(inputs) == 0 {
		return nil
	}
	var forms []ClassForm
	def := map[string]any{
		"Desc":   strings.TrimSpace(str(form["desc"])),
		"Inputs": formInputs(i.Class, inputs, &forms),
	}
	if def["Desc"] == "" {
		def["Desc"] = strings.TrimSpace(i.Description)
	}
	if css := str(form["css"]); css != "" {
		def["Css"] = css
	}
	out := map[string]any{
		"Dest":   "compliance variable",
		"Class":  i.Class,
		"Type":   "json",
		"Format": "dict",
	}
	if f := str(form["format"]); f != "" {
		out["Format"] = f
	}
	if k := str(form["key"]); k != "" {
		out["Key"] = k
		// the rules of a dict of dict hold the key once, as the key of the
		// dict
		out["EmbedKey"] = "No"
	}
	def["Outputs"] = []any{out}
	return append([]ClassForm{{Name: i.Class, Type: FormTypeObject, Definition: def}}, forms...)
}

// formInputs returns the inputs of a form of the collector, an input holding
// inputs made an embedded form of forms.
func formInputs(prefix string, inputs []any, forms *[]ClassForm) []any {
	out := make([]any, 0, len(inputs))
	for _, v := range inputs {
		in, ok := v.(map[string]any)
		if !ok {
			continue
		}
		o := map[string]any{}
		keys := make([]string, 0, len(in))
		for k := range in {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			switch val := in[k]; k {
			case "inputs":
				sub, _ := val.([]any)
				name := prefix + "." + str(in["id"])
				def := map[string]any{
					"Desc":    str(in["help"]),
					"Inputs":  formInputs(name, sub, forms),
					"Outputs": []any{map[string]any{"Format": "list of dict", "Type": "json"}},
				}
				if def["Desc"] == "" {
					def["Desc"] = str(in["label"])
				}
				*forms = append(*forms, ClassForm{Name: name, Type: FormTypeEmbedded, Definition: def})
				o["Type"] = "form"
				o["Form"] = name
			case "type":
				if _, ok := o["Type"]; !ok {
					o["Type"] = val
				}
			case "css":
				o["LabelCss"] = val
			case "mandatory", "strict_candidates", "read_only", "hidden", "multiple":
				if b, ok := val.(bool); ok {
					if b {
						o[pascal(k)] = "Yes"
					}
					continue
				}
				o[pascal(k)] = val
			default:
				o[pascal(k)] = val
			}
		}
		if _, ok := o["DisplayModeLabel"]; !ok {
			o["DisplayModeLabel"] = o["Id"]
		}
		out = append(out, o)
	}
	return out
}

// pascal returns the name of a key of the forms of the collector, as
// strict_candidates is StrictCandidates.
func pascal(s string) string {
	parts := strings.Split(s, "_")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "")
}
