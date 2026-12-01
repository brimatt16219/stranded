package cli

import (
	"errors"
	"fmt"
)

// ExitCode is a process exit status. The values are part of the CLI contract
// in spec section 7.
type ExitCode int

// Exit codes. Scripts depend on these values, so they must not change.
const (
	ExitOK          ExitCode = 0
	ExitFindings    ExitCode = 1
	ExitDrillFailed ExitCode = 2
	ExitConfig      ExitCode = 3
	ExitUsage       ExitCode = 64
	ExitInternal    ExitCode = 70
)

// ExitError is an error that decides the exit code of the process.
type ExitError struct {
	Code ExitCode
	Err  error
}

// Error returns the message of the wrapped error.
func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit code %d", e.Code)
	}
	return e.Err.Error()
}

// Unwrap returns the wrapped error.
func (e *ExitError) Unwrap() error { return e.Err }

// codeOf returns the exit code for an error returned by cobra. Command bodies
// are wrapped by markRunErrors, so an error without a code was raised by cobra
// while it parsed the command line.
func codeOf(err error) ExitCode {
	if err == nil {
		return ExitOK
	}
	if exit, ok := errors.AsType[*ExitError](err); ok {
		return exit.Code
	}
	return ExitUsage
}
