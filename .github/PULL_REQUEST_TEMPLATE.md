## What this changes

<!-- One or two sentences. If it changes a diagnosis, say which check and how. -->

## Why

<!-- The situation that is diagnosed wrongly, or not at all, today. -->

## How it was verified

<!--
The verification chain, plus whatever real-world run you did. If you ran it against a
real service, paste the relevant part of the report (redact addresses you would rather
not publish).
-->

```
gofmt -l . && go vet ./... && go build ./... && go test -race ./...
```

## Checklist

- [ ] `gofmt -l . && go vet ./... && go build ./... && go test -race ./...` passes locally
- [ ] New behaviour has a test that fails without this change
- [ ] No test opens a socket, resolves a name, or runs a system command; the fakes in `internal/netprobe/fake` are wired instead
- [ ] `go.mod` still has no `require` block, and no `go.sum` or vendor directory appeared
- [ ] User-visible changes are recorded in `CHANGELOG.md` under `Unreleased`
- [ ] Any README output I changed was produced by running the command, not written by hand
- [ ] Commit subjects follow the conventional format (`feat:`, `fix:`, `test:`, `docs:`, `ci:`, `refactor:`, `chore:`)
- [ ] Every commit is signed off (`git commit -s`), certifying the [DCO](../DCO) and the [contributor terms](../CONTRIBUTING.md#contributor-terms) — reachdoc is Apache-2.0

## Related issues

<!-- Closes #123 -->
