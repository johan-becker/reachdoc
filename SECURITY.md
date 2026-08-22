# Security Policy

## Supported versions

reachdoc is released from `main`. Fixes go into the next release; there are no
long-lived maintenance branches.

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
| < 0.1 | No |

## Reporting a vulnerability

Email **<jo_becker@mailbox.org>** with `reachdoc security` in the subject. Please do
not open a public issue for a vulnerability.

Include what you have: the version (`reachdoc --version`), the operating system, the
command line, and the smallest input that reproduces it. If you have a proof of
concept, attach it rather than describing it.

What to expect:

| Step | Timing |
| --- | --- |
| Acknowledgement of your report | within 5 days |
| Assessment, and a fix plan or an explanation of why it is not a vulnerability | within 14 days |
| Fix released, advisory published, credit given if you want it | as soon as the fix is verified |

This is a single-maintainer project, so those are honest targets rather than a
contractual SLA. You are welcome to chase a silent report.

## What is in scope

reachdoc parses input from places that a hostile party can influence, and those are the
interesting targets:

- **DNS replies.** reachdoc has its own wire-protocol client. Malformed replies,
  compression-pointer loops, oversized names and truncation handling are in scope.
- **TLS certificates.** The prober completes a handshake with verification off in order
  to describe what the server presented. A certificate that makes reachdoc crash,
  hang, or report a broken chain as valid is in scope.
- **HTTP responses.** Redirect chains, headers and status handling.
- **Command output.** `lsof`, `netstat`, `route`, `ufw`, `firewall-cmd`, `nft`,
  `iptables`, `pfctl` and `netsh` output is parsed; a crafted rule name or interface
  name that causes a crash or a wrong verdict is in scope.
- **The external prober contract.** A prober endpoint's response is untrusted input.
- **Anything that makes reachdoc send data somewhere the README does not say it does.**

## What is not in scope

- A wrong diagnosis that is merely wrong. That is a bug — please open an issue, ideally
  with `--json` output.
- The endpoints reachdoc queries by default (`api.ipify.org`, `api6.ipify.org`, `icanhazip.com`,
  `ifconfig.co`, `1.1.1.1`). Their behaviour is theirs; `--public-ip` and
  `--compare-resolver=off` switch them off entirely.
- Whatever an external prober you configured does with the address and port you told it.
- Reports that reachdoc "reveals" your public address or your listening ports. It is a
  diagnostic tool that you run on your own host; that is its purpose. Note that
  `--json` output contains addresses, so treat a pasted report as sensitive.

## Running it safely

reachdoc never changes anything: no firewall rules, no port mappings, no configuration
files. Every system command it runs is a read-only status query, and it needs no
elevated privileges — running under `sudo` only lets the firewall step read rule lists
that are otherwise unreadable.
