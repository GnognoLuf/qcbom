// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
)

// Global CLI exit codes matching the cmd/qcbom contract:
//   - 0: pass
//   - 1: policy violation
//   - 2: runtime, network, or schema error
const (
	ExitPass            = 0
	ExitPolicyViolation = 1
	ExitError           = 2
)

var (
	// ErrPolicyViolation marks cryptographic or PQC policy violations (exit code 1).
	ErrPolicyViolation = errors.New("policy violation")

	// ErrSchemaValidation marks CycloneDX Draft 7 JSON Schema failures (exit code 2).
	ErrSchemaValidation = errors.New("schema error")

	// ErrNetwork marks network or remote fetch failures (exit code 2).
	ErrNetwork = errors.New("network error")

	// ErrRuntime marks local I/O, parse, usage, or execution failures (exit code 2).
	ErrRuntime = errors.New("runtime error")
)

// ExitErrorCarrier wraps a categorized CLI failure together with its contract exit code.
type ExitErrorCarrier struct {
	Code int
	Kind error
	Err  error
}

func (e *ExitErrorCarrier) Error() string {
	if e.Err == nil {
		return e.Kind.Error()
	}
	return e.Err.Error()
}

func (e *ExitErrorCarrier) Unwrap() []error {
	if e.Kind != nil && e.Err != nil {
		return []error{e.Kind, e.Err}
	}
	if e.Err != nil {
		return []error{e.Err}
	}
	if e.Kind != nil {
		return []error{e.Kind}
	}
	return nil
}

// ExitCode returns the CLI exit code associated with this error.
func (e *ExitErrorCarrier) ExitCode() int {
	return e.Code
}

// NewPolicyViolationError wraps err as a policy violation (exit code 1).
func NewPolicyViolationError(err error) error {
	return &ExitErrorCarrier{
		Code: ExitPolicyViolation,
		Kind: ErrPolicyViolation,
		Err:  err,
	}
}

// NewSchemaError wraps err as a schema validation failure (exit code 2).
func NewSchemaError(err error) error {
	return &ExitErrorCarrier{
		Code: ExitError,
		Kind: ErrSchemaValidation,
		Err:  err,
	}
}

// NewNetworkError wraps err as a network failure (exit code 2).
func NewNetworkError(err error) error {
	return &ExitErrorCarrier{
		Code: ExitError,
		Kind: ErrNetwork,
		Err:  err,
	}
}

// NewRuntimeError wraps err as a runtime failure (exit code 2).
func NewRuntimeError(format string, args ...any) error {
	return &ExitErrorCarrier{
		Code: ExitError,
		Kind: ErrRuntime,
		Err:  fmt.Errorf(format, args...),
	}
}
