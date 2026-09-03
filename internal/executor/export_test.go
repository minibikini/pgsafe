package executor

import (
	"context"
	"os"

	"github.com/minibikini/pgsafe/internal/domain"
)

// EvaluatePrecondition exports evaluatePrecondition for external package tests.
func (e *Executor) EvaluatePrecondition(ctx context.Context, op domain.Operation, doc domain.PlanDocument, envGetter func(string) string) PreconditionResult {
	return e.evaluatePrecondition(ctx, op, doc, envGetter)
}

// VerifyPostconditions exports verifyPostconditions for external package tests.
func (e *Executor) VerifyPostconditions(ctx context.Context, doc domain.PlanDocument) *ApplyError {
	return e.verifyPostconditions(ctx, doc)
}

// MockTestIdentity configures the executor to resolve "root" and "postgres" to current user
// during unit tests outside of a root Linux environment.
func MockTestIdentity(e *Executor) {
	if os.Geteuid() != 0 {
		e.LookupUID = func(name string) (int, error) {
			if name == "root" || name == "postgres" {
				return os.Getuid(), nil
			}
			return LookupUID(name)
		}
		e.LookupGID = func(name string) (int, error) {
			if name == "root" || name == "postgres" {
				return os.Getgid(), nil
			}
			return LookupGID(name)
		}
	}
}
