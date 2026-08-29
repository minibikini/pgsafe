package executor

import (
	"fmt"
	"os"
	"strings"
)

type PreconditionState int

const (
	PreconditionPending PreconditionState = iota
	PreconditionAlreadySatisfied
	PreconditionConflict
)

func CheckFilePrecondition(path string, desiredContent string, expectedHash string, mustNotExist bool) (PreconditionState, string) {
	contentBytes, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if mustNotExist {
				return PreconditionPending, ""
			}
			return PreconditionConflict, fmt.Sprintf("file %s does not exist, expected hash %s", path, expectedHash)
		}
		return PreconditionConflict, fmt.Sprintf("failed to read %s: %v", path, err)
	}

	actualContent := string(contentBytes)
	actualHash := HashString(actualContent)

	if strings.TrimSpace(actualContent) == strings.TrimSpace(desiredContent) {
		return PreconditionAlreadySatisfied, ""
	}

	if mustNotExist {
		return PreconditionConflict, fmt.Sprintf("file %s exists with hash %s, expected to not exist", path, actualHash)
	}

	if expectedHash != "" && actualHash != expectedHash {
		return PreconditionConflict, fmt.Sprintf("file %s modified: expected hash %s, found %s", path, expectedHash, actualHash)
	}

	return PreconditionPending, ""
}

func CheckSecretRemovePrecondition(path string, expectedHash string) (PreconditionState, string) {
	contentBytes, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return PreconditionAlreadySatisfied, ""
		}
		return PreconditionConflict, fmt.Sprintf("failed to read %s: %v", path, err)
	}

	actualHash := HashString(string(contentBytes))
	if expectedHash != "" && actualHash != expectedHash {
		return PreconditionConflict, fmt.Sprintf("file %s modified before removal: expected hash %s, found %s", path, expectedHash, actualHash)
	}

	return PreconditionPending, ""
}
