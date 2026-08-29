package domain

type CheckStatus string

const (
	CheckPass CheckStatus = "pass"
	CheckWarn CheckStatus = "warn"
	CheckFail CheckStatus = "fail"
	CheckSkip CheckStatus = "skip"
)

type CheckResult struct {
	ID       string      `json:"id"`
	Status   CheckStatus `json:"status"`
	Summary  string      `json:"summary"`
	Actual   any         `json:"actual,omitempty"`
	Expected any         `json:"expected,omitempty"`
	Detail   string      `json:"detail,omitempty"`
}
