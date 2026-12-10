package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"

	"gbo-demo/qtsp-reference/internal/issuance"
	"gbo-demo/qtsp-reference/internal/login"
	"gbo-demo/qtsp-reference/internal/qtsp"
)

// Product is a verification choice. It compares values submitted in the
// request form, not values taken from the citizen's login.
type Product struct {
	ID          string
	Label       string
	Description string
	// Identifier is the attribute the product verifies; empty when the
	// product is not available yet.
	Identifier   string
	VCT          string
	Fields       []Field
	Endpoint     string
	PersonalData bool
	Disabled     bool
	// Upload, when set, makes the citizen upload a document first; its
	// fields appear only after the upload.
	Upload *Upload
}

// Upload prompts for the document required by a product. The demo discards
// the file without extracting any data.
type Upload struct {
	Prompt string
}

// Field is one input of a product: Name is its key in the attribute value.
type Field struct {
	Name, Label, Hint, Example string
	Required                   bool
	// Wide spans the whole row of the field grid.
	Wide bool
}

// Available reports whether the product can be requested.
func (p Product) Available() bool { return !p.Disabled && (p.Identifier != "" || p.PersonalData) }

const (
	enableUAddressProduct  = "address-enable-u"
	enableUPersonalProduct = "person-enable-u"
)

type productVerification struct {
	VCT        string
	Attributes []qtsp.Attribute
	Endpoint   string
}

// DemoProducts are the products of the demo's request page. The address
// fields are those of the ASIP's address attribute. All are required: the
// ASIP compares the whole address, so a missing field can never match. The
// address and market stall permit examples are for test person Frouke Jansen.
// The permit date follows the source's format (ICTU/GBO-demo#797).
var DemoProducts = []Product{
	{
		ID: "address", Label: "Adres", Description: "We laten bij de bron controleren of dit adres klopt.",
		Identifier: addressAttribute, VCT: issuance.AddressVCT,
		Fields: []Field{
			{Name: "street", Label: "Straat", Example: "Coolsingel", Required: true},
			{Name: "house_number", Label: "Huisnummer", Hint: "met toevoeging", Example: "12 B", Required: true},
			{Name: "postal_code", Label: "Postcode", Example: "3011 AD", Required: true},
			{Name: "city", Label: "Woonplaats", Example: "Rotterdam", Required: true},
			{Name: "country", Label: "Land", Hint: "landcode", Example: "NL", Required: true, Wide: true},
		},
	},
	{
		ID: "standplaatsvergunning", Label: "Standplaatsvergunning",
		Description: "We laten bij de gemeente controleren of u een geldige standplaatsvergunning heeft.",
		Identifier:  marketStallPermitAttribute, VCT: issuance.PermitVCT,
		Fields: []Field{
			{Name: "permit_number", Label: "Zaaknummer", Example: "CLZ-00002340", Required: true},
			{Name: "holder_name", Label: "Vergunninghouder", Example: "Frouke Jansen", Required: true},
			{Name: "valid_until", Label: "Geldig tot", Hint: "dd-mm-jjjj", Example: "02-08-2027", Required: true, Wide: true},
		},
		Upload: &Upload{
			Prompt: "Upload een scan, foto of pdf van uw vergunning. Deze demo leest het bestand niet uit.",
		},
	},
}

// The messages of the request page.
const (
	msgNoProduct          = "Kies wat u wilt laten verifiëren."
	msgProductUnavailable = "Dit product is nog niet beschikbaar. Kies een ander product."
	msgUnknownProduct     = "Dit product bestaat niet. Kies een product uit de lijst."
	msgNoUpload           = "Upload uw vergunning."
	msgUploadTooLarge     = "Het bestand is te groot. Upload een bestand van hoogstens 10 MB."
	noticeUploaded        = "Bestand ontvangen. Vul de gegevens in die u wilt laten verifiëren."
)

// maxUpload bounds the body of an upload, the document included.
const maxUpload = 10 << 20

// fileField is the file input of a product's document.
func fileField(product string) string { return "file-" + product }

// productForm is the request page's state: the chosen product, the values
// typed per field, and the messages to show.
type productForm struct {
	Selected string
	Values   map[string]string
	// Uploaded holds the products whose document was uploaded in this login;
	// Notice says that a file was just received.
	Uploaded map[string]bool
	Notice   string
	// Errors are per field, by input id; Summary lists every message.
	Errors  map[string]string
	Summary []formError
}

type formError struct{ Target, Message string }

// fieldID is the id of a product's input on the page.
func fieldID(product, field string) string { return "f-" + product + "-" + field }

// defaultForm selects the first available product and leaves all fields empty.
// An upload unlocks its product's fields without supplying any values.
func defaultForm(products []Product, uploaded map[string]bool) productForm {
	f := productForm{Values: map[string]string{}, Errors: map[string]string{}, Uploaded: map[string]bool{}}
	for _, p := range products {
		if f.Selected == "" && p.Available() {
			f.Selected = p.ID
		}
		if p.Upload != nil && uploaded[p.ID] {
			f.Uploaded[p.ID] = true
		}
	}
	return f
}

// fail adds a message at the input with id target.
func (f *productForm) fail(target, message string) {
	f.Errors[target] = message
	f.Summary = append(f.Summary, formError{Target: target, Message: message})
}

// readProduct reads the posted form: the attribute to verify, or the form
// again with what is wrong. Only the chosen product's fields are checked. A
// product with a document can be requested only when uploaded holds it.
func readProduct(products []Product, form url.Values, uploaded map[string]bool) (productVerification, productForm, bool) {
	f := productForm{Selected: form.Get("product"), Values: map[string]string{}, Errors: map[string]string{}, Uploaded: map[string]bool{}}
	for _, p := range products {
		if p.Upload != nil && uploaded[p.ID] {
			f.Uploaded[p.ID] = true
		}
		for _, fl := range p.Fields {
			id := fieldID(p.ID, fl.Name)
			f.Values[id] = strings.TrimSpace(form.Get(id))
		}
	}
	var chosen *Product
	for i := range products {
		if products[i].ID == f.Selected {
			chosen = &products[i]
		}
	}
	switch {
	case f.Selected == "":
		f.Summary = append(f.Summary, formError{Message: msgNoProduct})
		return productVerification{}, f, false
	case chosen == nil:
		f.Selected = ""
		f.Summary = append(f.Summary, formError{Message: msgUnknownProduct})
		return productVerification{}, f, false
	case !chosen.Available():
		f.Selected = ""
		f.Summary = append(f.Summary, formError{Message: msgProductUnavailable})
		return productVerification{}, f, false
	case chosen.Upload != nil && !f.Uploaded[chosen.ID]:
		f.fail(fileField(chosen.ID), msgNoUpload)
		return productVerification{}, f, false
	}

	value := map[string]string{}
	for _, fl := range chosen.Fields {
		id := fieldID(chosen.ID, fl.Name)
		v := f.Values[id]
		if v == "" {
			if fl.Required {
				f.fail(id, "Vul "+strings.ToLower(fl.Label)+" in.")
			}
			continue
		}
		value[fl.Name] = v
	}
	if len(f.Summary) > 0 {
		return productVerification{}, f, false
	}
	if chosen.PersonalData {
		identity, err := login.Mock(value["family_name"], value["given_name"], value["birth_date"], value["nationalities"])
		if err != nil {
			f.Summary = append(f.Summary, formError{Message: "Gebruik JJJJ-MM-DD voor de geboortedatum en tweeletterige landcodes voor nationaliteiten."})
			return productVerification{}, f, false
		}
		return productVerification{Endpoint: chosen.Endpoint, VCT: chosen.VCT, Attributes: []qtsp.Attribute{
			personalAttribute(familyNameAttribute, "family_name", identity.FamilyName),
			personalAttribute(givenNameAttribute, "given_name", identity.GivenName),
			personalAttribute(birthDateAttribute, "birth_date", identity.Birthdate),
			personalAttribute(nationalityAttribute, "nationalities", identity.Nationalities),
		}}, f, true
	}

	raw, _ := json.Marshal(value)
	return productVerification{
		VCT:        chosen.VCT,
		Attributes: []qtsp.Attribute{{Identifier: chosen.Identifier, Value: raw}},
		Endpoint:   chosen.Endpoint,
	}, f, true
}

func personalAttribute(identifier, key string, value any) qtsp.Attribute {
	raw, _ := json.Marshal(map[string]any{key: value})
	return qtsp.Attribute{Identifier: identifier, Value: raw}
}

// uploadable returns the available product id with a document, or nil.
func uploadable(products []Product, id string) *Product {
	for i := range products {
		if products[i].ID == id && products[i].Available() && products[i].Upload != nil {
			return &products[i]
		}
	}
	return nil
}

// formView is what the request page template gets.
type formView struct {
	Products []Product
	Form     productForm
	Who      *login.Identity
}

func (v formView) HasAvailableProduct() bool {
	return slices.ContainsFunc(v.Products, Product.Available)
}

func (h *Handler) renderForm(w http.ResponseWriter, status int, f productForm, who *login.Identity) {
	render(w, status, formPage, formView{Products: h.products, Form: f, Who: who})
}

// outcomeBadge is how the result page shows a verification result: a colour,
// an icon and the result in words, so that no result depends on colour alone.
type outcomeBadge struct{ Class, Icon, Text string }

func badge(result string) outcomeBadge {
	switch result {
	case "Match":
		return outcomeBadge{"match", "✓", "Match"}
	case "MatchWithVariation":
		return outcomeBadge{"var", "≈", "MatchWithVariation"}
	case "NoMatch":
		return outcomeBadge{"no", "✕", "NoMatch"}
	default:
		return outcomeBadge{"unk", "?", result}
	}
}

// shown is an attribute value as the result page shows it: an address on
// one line, a list joined, another object as key: value pairs.
func shown(raw json.RawMessage) string {
	var v any
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	return show(v)
}

func show(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		parts := make([]string, 0, len(t))
		for _, x := range t {
			parts = append(parts, show(x))
		}
		return strings.Join(parts, ", ")
	case map[string]any:
		if _, ok := t["street"]; ok {
			line := func(keys ...string) string {
				var out []string
				for _, k := range keys {
					if s := show(t[k]); s != "" && t[k] != nil {
						out = append(out, s)
					}
				}
				return strings.Join(out, " ")
			}
			parts := []string{line("street", "house_number"), line("postal_code", "city"), line("country")}
			var kept []string
			for _, p := range parts {
				if p != "" {
					kept = append(kept, p)
				}
			}
			return strings.Join(kept, ", ")
		}
		if len(t) == 1 {
			for _, x := range t {
				return show(x)
			}
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+": "+show(t[k]))
		}
		return strings.Join(parts, ", ")
	case nil:
		return ""
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}
