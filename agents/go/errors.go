package kova

import (
	"errors"
	"fmt"
)

// BlockedError is returned (or panicked and recovered at the HTTP/Lambda boundary) when RASP
// mode blocks a confirmed exploit before the sink executes.
type BlockedError struct {
	Finding    *Finding
	StatusCode int
}

func NewBlockedError(f *Finding) *BlockedError {
	return &BlockedError{
		Finding:    f,
		StatusCode: 403,
	}
}

func (e *BlockedError) Error() string {
	if e == nil || e.Finding == nil {
		return "Request blocked by Kova RASP"
	}
	return fmt.Sprintf("Request blocked by Kova RASP (%s at %s)", e.Finding.Rule, e.Finding.Sink)
}

// IsBlocked checks whether err (or any wrapped error in its chain) is a Kova BlockedError.
func IsBlocked(err error) (*BlockedError, bool) {
	if err == nil {
		return nil, false
	}
	var blocked *BlockedError
	if errors.As(err, &blocked) {
		return blocked, true
	}
	return nil, false
}
