package output

import (
	"encoding/json"
	"errors"
	"io"

	"github.com/minibikini/pgsafe/internal/domain"
)

func RenderJSON(w io.Writer, report domain.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func RenderErrorJSON(w io.Writer, err error) error {
	code := domain.ErrCodeDiscoveryFailed
	msg := "discovery failed"
	detail := ""

	var opErr *domain.OpError
	if errors.As(err, &opErr) {
		code = opErr.Code
		msg = opErr.Message
		detail = opErr.Detail
	} else if err != nil {
		msg = err.Error()
	}

	envelope := domain.ErrorEnvelope{
		SchemaVersion: 1,
		Error: domain.ErrorDetail{
			Code:    code,
			Message: msg,
			Detail:  detail,
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(envelope)
}
