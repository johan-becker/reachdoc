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

Commit with `-s`. Every commit needs a `Signed-off-by` line certifying the
[Developer Certificate of Origin](DCO); see [Contributor terms](#contributor-terms)
below for what that means and for the licensing agreement that goes with it.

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

## Contributor terms

Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).

reachdoc is open source under the [Apache License, Version 2.0](LICENSE).
This section exists to state plainly what terms your contribution arrives
under — including the patent licence Apache-2.0 carries — rather than leave
anyone to guess at them.

**Sign off every commit.**

```sh
git commit -s -m "fix: read nftables one address family at a time"
```

`-s` appends a line naming you:

```
Signed-off-by: Jane Doe <jane@example.com>
```

That line certifies the [Developer Certificate of Origin 1.1](DCO) — the same
one the Linux kernel uses. In short: you wrote the contribution, or you have the
right to submit it, and you understand it will be public for ever. The full text
is in [DCO](DCO); read it before you sign off. Commits without a sign-off cannot
be merged.

**The licensing part is settled by the licence itself.** There is no contributor
licence agreement to sign, and none is wanted. Section 5 of the Apache License,
Version 2.0 already says it:

> Unless You explicitly state otherwise, any Contribution intentionally
> submitted for inclusion in the Work by You to the Licensor shall be under the
> terms and conditions of this License, without any additional terms or
> conditions.

So, plainly: **your contribution is licensed under Apache-2.0, on the same terms
as the rest of the project, by default.** That is the licence operating as
written, not an extra term added on top of it. Two consequences worth spelling
out:

- everyone who receives reachdoc receives your contribution under Apache-2.0 —
  there is no separate commercial grant, no relicensing clause, and no future
  change of terms waiting to be triggered; and
- you grant, as section 3 of that licence provides, a perpetual, worldwide,
  non-exclusive, irrevocable, royalty-free patent licence over your
  contribution to everyone who receives the software.

**You keep your copyright.** This is a licence, not an assignment. Nothing here
takes your work away from you: you may keep using, relicensing and republishing
your own contribution anywhere else, under any terms you like.

The reachdoc name and logo are a separate matter from the code, and the code
licence grants no rights in them — see [TRADEMARKS.md](TRADEMARKS.md).

If that is not something you want to agree to — a completely reasonable
position — please open an issue describing the change instead of a pull request,
and I will implement it myself. Bug reports, reproductions, real-world
diagnoses, benchmarks and documentation corrections need none of this and are
very welcome.

Questions about any of it: <jo_becker@mailbox.org>.
