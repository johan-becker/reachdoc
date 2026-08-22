# Contributing to reachdoc

Thank you for taking the time. reachdoc is a diagnostic tool, so the bar for a change
is not only "does it work" but "does it tell the truth, and does it say something a
tired person at 23:00 can act on".

## Build and test

Go 1.23 or newer. There is nothing else to install: no linter, no code generation, no
build tags, no third-party modules.

```sh
git clone https://github.com/johan-becker/reachdoc
cd reachdoc
go build ./cmd/reachdoc
```

The verification chain is one line, and it is exactly what CI runs:

```sh
gofmt -l . && go vet ./... && go build ./... && go test -race ./...
```

Coverage per package, when you want to see where a change lands:

```sh
go test -cover ./...
```

## The rules that keep this codebase honest

**No dependencies.** `go.mod` has no `require` block, and there is no `go.sum` and no
vendor directory. A CI job fails the build if a requirement appears, or if any package
outside the standard library and this module enters the import graph. If you need
something from a library, write the part you need or open an issue first.

**No test touches the network.** Every external interaction — DNS, dialling, HTTP,
interface enumeration, listening sockets, firewalls, routing tables, running a command
— goes through an interface in `internal/netprobe`, and every test wires the fakes in
`internal/netprobe/fake`. A CI job runs the whole suite inside an empty network
namespace with `GOPROXY=off`; if your test needs a socket, it will fail there. Where a
real protocol is unavoidable, build it locally: the DNS tests decode hand-built wire
bytes, the TLS tests handshake over `net.Pipe`, and certificates are issued at run time
against the suite's fixed clock.

**Tests are table-driven and assert on behaviour.** Assert on what the user sees: the
status, the summary, the fix. `wantMentions` in `internal/checks/helpers_test.go` is
the usual way to say "this advice must appear".

**A check must earn its failure.** `Fail` means "this is broken and here is the fix".
If reachdoc cannot establish something with certainty — an unprivileged firewall query,
a missing WAN address — the answer is `Warn` with the command that would settle it, not
a guess. A `Fail` short-circuits the rest of the chain, so a wrong one hides everything
downstream.

**Write the fix, not the error.** Every `Warn` and `Fail` needs `Fix` steps that can be
pasted into a terminal or followed in a router UI, in the order a person would try them.

## Commits

Conventional commit subjects, imperative mood, lower case after the type:

```
feat: detect double NAT from the router's WAN address
fix: bracket IPv6 literals wherever an address and port are printed
test: cover the CGNAT edges of RFC 6598 in both families
docs: write the README
ci: verify on three platforms
refactor: move the address classifier out of the NAT check
chore: ignore build output
```

Types in use: `feat`, `fix`, `test`, `docs`, `ci`, `refactor`, `chore`. Keep the subject
under about 72 characters and add a body whenever the change deserves an explanation —
why, what was measured, what was rejected. Work on a branch named for what it does
(`feat/…`, `fix/…`, `docs/…`, `ci/…`) and merge with `--no-ff` so the branch stays
visible in the history.

## Pull requests

Before opening one:

- `gofmt -l . && go vet ./... && go build ./... && go test -race ./...` passes locally.
- New behaviour has a test that fails without the change.
- User-visible changes are in `CHANGELOG.md` under `Unreleased`.
- The README stays true. Any example output printed there was produced by running the
  command, not by writing what it should say.

In the pull request itself, say what breaks if the change is wrong, and how you
verified it. A screenshot of a real diagnosis is worth a paragraph — with private
addresses left in only if you are happy to have them public.

## Reporting a problem

A wrong diagnosis is the worst bug this tool can have, and the most useful report is
`reachdoc --json` output for the run plus what the true cause turned out to be. Redact
anything you do not want published; the addresses matter more than the names.

Security issues go to <jo_becker@mailbox.org>, privately — see [SECURITY.md](SECURITY.md).
Everything else belongs in an issue.

By contributing you agree that your work is licensed under the
[Apache License, Version 2.0](LICENSE),
and that you will follow the [Code of Conduct](CODE_OF_CONDUCT.md).
