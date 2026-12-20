---
name: go-table-tests
description: Write idiomatic table-driven tests for Go functions, including subtests, t.Parallel and testify-free assertions. Use when the user asks for Go unit tests or wants to improve test coverage of a Go package.
---

# Go Table-Driven Tests

Follow the pattern in `examples/slug_test.go`.

1. Read the function under test and list its behaviours, edge cases (empty input, nil, unicode, boundaries) and error paths.
2. Create `<file>_test.go` in the same package (use `package foo_test` only if the user prefers black-box tests).
3. Define `tests := []struct{ name string; in ...; want ...; wantErr bool }{...}`.
4. Loop with `t.Run(tt.name, func(t *testing.T) { ... })`; add `t.Parallel()` when the function has no shared state.
5. Use `if got != tt.want { t.Errorf("Slug(%q) = %q, want %q", tt.in, got, tt.want) }`. For structs use `reflect.DeepEqual` or `cmp.Diff` if `github.com/google/go-cmp` is already a dependency.
6. Run `go test ./... -run TestName -v` and `go vet ./...`, and fix anything that fails.
