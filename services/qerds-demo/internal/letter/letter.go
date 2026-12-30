// Package letter makes the made-up decision the test authority sends.
package letter

import (
	"bytes"
	"fmt"
	"strings"
	"time"
	_ "time/tzdata" // the image has none
)

var amsterdam = func() *time.Location {
	l, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		panic(err)
	}
	return l
}()

// Decision is a one-page PDF for a company.
func Decision(company, euid string, date time.Time) []byte {
	var text strings.Builder
	for i, line := range []string{
		"Besluit op uw aanvraag (test)", "",
		"Aan: " + company, "Bedrijfsnummer: " + euid, "Datum: " + date.In(amsterdam).Format("02-01-2006"), "",
		"Uw aanvraag is goedgekeurd.", "",
		"Dit besluit is verzonnen, voor een demonstratie van aangetekende",
		"digitale bezorging. Er kunnen geen rechten aan worden ontleend.",
	} {
		size := 12
		if i == 0 {
			size = 18
		}
		fmt.Fprintf(&text, "BT /F1 %d Tf 60 %d Td (%s) Tj ET\n", size, 760-24*i, strings.NewReplacer(`\`, `\\`, "(", `\(`, ")", `\)`).Replace(line))
	}
	var pdf bytes.Buffer
	pdf.WriteString("%PDF-1.4\n")
	var offsets []int
	for i, object := range []string{
		"<</Type/Catalog/Pages 2 0 R>>",
		"<</Type/Pages/Kids[3 0 R]/Count 1>>",
		"<</Type/Page/Parent 2 0 R/MediaBox[0 0 595 842]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
		fmt.Sprintf("<</Length %d>>stream\n%s\nendstream", text.Len(), text.String()),
		"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>",
	} {
		offsets = append(offsets, pdf.Len())
		fmt.Fprintf(&pdf, "%d 0 obj%s\nendobj\n", i+1, object)
	}
	index := pdf.Len()
	fmt.Fprintf(&pdf, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&pdf, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&pdf, "trailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, index)
	return pdf.Bytes()
}
