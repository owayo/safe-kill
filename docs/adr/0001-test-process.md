# 0001. Use the test executable as a uniquely named child

Accepted on 2026-12-20.

## Context

The name-based tests need a real process whose name cannot match a different test's child or an unrelated process. The partial-success test also needs an orphan with the same name as the child. Each process must stay alive for a dry run and retain the default handling of SIGTERM.

On Ubuntu 26.04, the system's multicall implementation of `/bin/sleep` exits with status 1 when invoked through a symlink with a unique name. A process list can still show the exited child before its parent reaps it. This caused the dry-run and signal-delivery tests to fail.

## Decision

Link the current test executable under the unique name and run just `common::wait_for_signal` with `--ignored --exact`. This helper waits for up to 60 seconds so a failed test cannot leave it running indefinitely. The regular test run skips the helper itself. Both test suites still check the actual process name, ancestry and signal delivery through the operating system.

## Alternatives and consequences

Changing only `argv[0]` does not set the process name used for matching. Keeping the symlink and overriding `argv[0]` with `sleep` still failed on Ubuntu 26.04. Using an ordinary process named `sleep` could target other processes.

This approach depends on the Rust test harness accepting an exact test name. Revisit it if the harness changes, the helper is renamed, or a supported OS stops exposing the symlink name. The production executable has no test mode.
