package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/johan-becker/reachdoc/internal/checks"
)

// ScriptOptions controls how the remediation script is written.
type ScriptOptions struct {
	// GOOS picks the shell: "windows" gets PowerShell, everything else gets
	// POSIX sh.
	GOOS string
	// Command is the reachdoc invocation that produced the report. It goes in
	// the header so that a script found on disk months later can be traced
	// back to the run that generated it.
	Command string
}

// WriteFixScript writes the remediation for a finished run as a commented
// script.
//
// reachdoc never executes any of it, and this is the reason the feature is
// safe enough to exist. Everything here changes something -- firewall rules,
// router configuration, a service's settings -- and a diagnostic that applied
// its own conclusions would eventually apply a wrong one to somebody's
// production host at two in the morning. Printing is the whole safety model.
//
// The script is written to be read first: reachdoc's own advice stays in place
// as comments, so a line that cannot be pasted into a shell is still there to
// explain the one that can.
func WriteFixScript(w io.Writer, doc Document, opts ScriptOptions) error {
	sh := newScriptWriter(opts.GOOS)
	b := &strings.Builder{}

	b.WriteString(sh.shebang)
	// Every header line goes through writeComment rather than Fprintf: the
	// target and the invocation are both attacker-shaped strings, clean()
	// deliberately lets a newline through, and a "%s" that meets one turns the
	// rest of an argv into a live line in a file the user has been told to run.
	writeComment(b, sh.comment, fmt.Sprintf("reachdoc %s -- remediation for %s", doc.Version, doc.Target.String()))
	writeComment(b, sh.comment, "Generated from the run started at "+doc.StartedAt+".")
	if opts.Command != "" {
		writeComment(b, sh.comment, "Produced by: "+opts.Command)
	}
	for _, line := range scriptPreamble {
		writeComment(b, sh.comment, line)
	}
	b.WriteString("\n")
	b.WriteString(sh.strictMode)
	b.WriteString("\n")
	// What the run was about, recorded at the top so that a script found on
	// disk months later says so. The emitted commands spell their port out
	// rather than interpolating these, because a line that is copied out of
	// the script on its own still has to work.
	fmt.Fprintf(b, sh.assign, "PORT", sh.quote(fmt.Sprint(doc.Target.Port)))
	fmt.Fprintf(b, sh.assign, sh.hostVar, sh.quote(clean(doc.Target.Host)))
	b.WriteString("\n")

	actionable := 0
	for _, res := range doc.Results {
		if res.Status != checks.StatusFail && res.Status != checks.StatusWarn {
			continue
		}
		if len(res.Fix) == 0 {
			continue
		}
		actionable++
		writeSection(b, sh, actionable, res)
	}

	if actionable == 0 && len(doc.Verdict.Fix) > 0 {
		// Nothing in the chain is broken and the verdict still has advice,
		// which is the service preset's: every packet arrives and the service
		// refuses the request anyway.
		actionable++
		writeSection(b, sh, actionable, checks.Result{
			Title:   firstNonEmpty(doc.Verdict.Title, "Service configuration"),
			Status:  doc.Verdict.Status,
			Summary: doc.Verdict.Cause,
			Fix:     doc.Verdict.Fix,
		})
	}

	if actionable == 0 {
		writeComment(b, sh.comment, "reachdoc found nothing that needs a command. The run produced no failure "+
			"and no warning that carries remediation, so this script is empty on purpose.")
		b.WriteString("\n")
	} else {
		writeComment(b, sh.comment, "End of the remediation. Re-run reachdoc afterwards: a fix that was not "+
			"the cause leaves the verdict unchanged, and that is worth knowing before you change anything else.")
		b.WriteString("\n")
	}

	_, err := io.WriteString(w, b.String())
	return err
}

// scriptPreamble is the warning at the top of every generated script. It is
// the part that has to survive any rewrite of this file.
var scriptPreamble = []string{
	"",
	"reachdoc did not run any of this, and will not. It is a diagnostic: it reads " +
		"state and never changes it. Printing the remediation instead of applying it is " +
		"deliberate, and it is the only reason this is safe to generate at all.",
	"",
	"Read every line before you run it. These commands change firewall rules, router " +
		"configuration and service settings; several need root; and a command that fixes " +
		"one host can lock you out of another.",
	"",
	"Lines beginning with the comment character are reachdoc's own advice, kept in place " +
		"so this script explains itself. Everything else is a command, exactly as reachdoc " +
		"would have printed it in the report.",
}

// scriptWriter holds the handful of things that differ between a POSIX shell
// and PowerShell.
type scriptWriter struct {
	shebang    string
	comment    string
	strictMode string
	// assign is the assignment form, taking a variable name and an
	// already-quoted value.
	assign string
	// hostVar is what the target's host is called. PowerShell's $Host is a
	// read-only automatic variable: assigning it raises a terminating error
	// under $ErrorActionPreference = 'Stop', which killed the script on its
	// third line, before a single remediation command.
	hostVar string
	// quote renders a value as a literal this shell cannot be talked out of.
	quote     func(string) string
	rule      string
	isCommand func(line string) bool
}

func newScriptWriter(goos string) scriptWriter {
	if goos == "windows" {
		return scriptWriter{
			shebang:    "",
			comment:    "#",
			strictMode: "$ErrorActionPreference = 'Stop'\n",
			assign:     "$%s = %s\n",
			hostVar:    "REACHDOC_HOST",
			quote:      quotePowerShell,
			rule:       strings.Repeat("=", 74),
			isCommand:  func(line string) bool { return isKnownCommand(line, powershellCommands, true) },
		}
	}
	return scriptWriter{
		shebang:    "#!/bin/sh\n",
		comment:    "#",
		strictMode: "set -eu\n",
		assign:     "%s=%s\n",
		hostVar:    "HOST",
		quote:      quotePOSIX,
		rule:       strings.Repeat("=", 74),
		isCommand:  func(line string) bool { return isKnownCommand(line, shellCommands, false) },
	}
}

// quotePOSIX renders a value as a single-quoted POSIX literal.
//
// A single quote cannot appear inside single quotes at all, so it is closed,
// escaped and reopened, the standard POSIX dance. Wrapping a value in literal
// quotes and hoping is how `reachdoc --fix-script "ex'ample.com"` produced a
// script that was broken from its first line, and how a host of x';id;' turned
// a file the README tells you to read and run into one that runs id.
func quotePOSIX(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

// quotePowerShell renders a value as a single-quoted PowerShell literal, where
// a single quote is escaped by doubling it. Nothing expands inside single
// quotes there, so that is the whole of it.
func quotePowerShell(v string) string {
	return "'" + strings.ReplaceAll(v, "'", "''") + "'"
}

func writeSection(b *strings.Builder, sh scriptWriter, n int, res checks.Result) {
	fmt.Fprintf(b, "%s %s\n", sh.comment, sh.rule)
	fmt.Fprintf(b, "%s %d. %s  [%s]\n", sh.comment, n, clean(res.Title), strings.ToUpper(string(res.Status)))
	writeComment(b, sh.comment, res.Summary)
	fmt.Fprintf(b, "%s %s\n", sh.comment, sh.rule)
	b.WriteString("\n")

	for _, fix := range res.Fix {
		switch {
		case strings.Contains(fix, "\n"):
			// A configuration snippet rather than a command. It goes in as a
			// comment with its own line breaks intact, because re-flowing YAML
			// would destroy it.
			for _, line := range strings.Split(clean(fix), "\n") {
				fmt.Fprintf(b, "%s   %s\n", sh.comment, strings.TrimRight(line, " \t"))
			}
		case sh.isCommand(fix):
			b.WriteString(clean(fix) + "\n")
		default:
			writeComment(b, sh.comment, fix)
		}
		b.WriteString("\n")
	}
}

// writeComment wraps prose into comment lines, so that a long fix does not
// produce a 300-column script.
func writeComment(b *strings.Builder, marker, text string) {
	lines := wrap(text, scriptWidth-len(marker)-1)
	if len(lines) == 0 {
		b.WriteString(marker + "\n")
		return
	}
	for _, line := range lines {
		fmt.Fprintf(b, "%s %s\n", marker, line)
	}
}

// scriptWidth is where comment prose wraps. Scripts get read in editors and
// pasted into terminals, so it is a little narrower than the report.
const scriptWidth = 88

// isKnownCommand decides whether a fix line can be pasted into a shell as it
// stands.
//
// The test is a whitelist of first words rather than a guess at English,
// because the consequence of being wrong points one way: a command mistaken
// for prose is merely commented out, while prose mistaken for a command
// produces a script that fails on a sentence. Anything unrecognised is a
// comment.
func isKnownCommand(line string, known map[string]bool, foldCase bool) bool {
	line = strings.TrimSpace(line)
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return false
	}
	// A line that ends in a full stop is a sentence. No invocation reachdoc
	// prints does, and "Docker publishes to loopback when ..." begins with a
	// program name and is prose.
	if strings.HasSuffix(line, ".") {
		return false
	}
	first := fields[0]
	if known[first] {
		return true
	}
	// PowerShell cmdlets are conventionally capitalised; shell binaries are
	// not, and folding case there would turn the sentence above into a command.
	return foldCase && known[strings.ToLower(first)]
}

// shellCommands are the programs reachdoc's advice actually invokes. Adding a
// remediation that calls something new means adding it here, or the line is
// printed as a comment -- which is the safe direction to be wrong in.
var shellCommands = map[string]bool{
	"sudo": true, "doas": true,
	"ufw": true, "firewall-cmd": true, "nft": true, "iptables": true, "ip6tables": true,
	"pfctl": true, "netsh": true, "socketfilterfw": true,
	"systemctl": true, "journalctl": true, "service": true,
	"docker": true, "podman": true,
	"ip": true, "route": true, "ss": true, "netstat": true, "lsof": true,
	"curl": true, "dig": true, "nslookup": true, "host": true, "ping": true, "nc": true,
	"openssl": true, "certbot": true, "occ": true, "php": true,
	"nginx": true, "apachectl": true, "caddy": true,
	"echo": true, "cat": true, "grep": true, "sed": true, "chmod": true, "chown": true,
	"reachdoc": true,
}

// powershellCommands are the cmdlets the Windows advice uses.
var powershellCommands = map[string]bool{
	"new-netfirewallrule": true, "get-netfirewallrule": true, "set-netfirewallrule": true,
	"get-netfirewallprofile": true, "set-netfirewallprofile": true, "get-netfirewallportfilter": true,
	"test-netconnection": true, "resolve-dnsname": true, "restart-service": true,
	"get-service": true, "netsh": true, "reachdoc": true,
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
