// Copyright 2026 GnognoLuf
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"net"

	"github.com/GnognoLuf/qcbom/internal/cli"
)

// Global CLI exit-code contract for qcbom:
//   - ExitPass (0): pass
//   - ExitPolicyViolation (1): policy violation
//   - ExitError (2): runtime, network, or schema error
const (
	ExitPass            = 0
	ExitPolicyViolation = 1
	ExitError           = 2
)

// ExitCoder is implemented by errors that declare an explicit CLI exit code.
type ExitCoder interface {
	ExitCode() int
}

// ResolveExitCode maps any command execution result to the global qcbom exit-code contract:
// 0 (pass), 1 (policy violation), or 2 (runtime, network, or schema error).
func ResolveExitCode(err error) int {
	if err == nil {
		return ExitPass
	}

	if errors.Is(err, cli.ErrPolicyViolation) {
		return ExitPolicyViolation
	}

	var netErr net.Error
	if errors.As(err, &netErr) ||
		errors.Is(err, cli.ErrNetwork) ||
		errors.Is(err, cli.ErrSchemaValidation) ||
		errors.Is(err, cli.ErrRuntime) {
		return ExitError
	}

	var coder ExitCoder
	if errors.As(err, &coder) {
		switch coder.ExitCode() {
		case ExitPass:
			return ExitPass
		case ExitPolicyViolation:
			return ExitPolicyViolation
		default:
			return ExitError
		}
	}

	// All other failures (CLI usage/flag errors, I/O errors, unexpected runtime errors)
	// map to exit code 2 under the global contract.
	return ExitError
}
