package output

import (
	"encoding/json"
	"errors"
	"io"

	"github.com/minibikini/pgsafe/internal/domain"
	"github.com/minibikini/pgsafe/internal/executor"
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
	var appErr *executor.ApplyError
	if errors.As(err, &opErr) {
		code = opErr.Code
		msg = opErr.Message
		detail = opErr.Detail
	} else if errors.As(err, &appErr) {
		code = appErr.Code
		msg = appErr.Message
		detail = appErr.Detail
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
