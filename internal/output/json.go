package output

import (
	"encoding/json"
	"io"

	"github.com/minibikini/pgsafe/internal/domain"
)

func RenderJSON(w io.Writer, report domain.Report) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}
