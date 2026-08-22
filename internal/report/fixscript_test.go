package report

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/johan-becker/reachdoc/internal/checks"
)

func fixScript(t *testing.T, goos string, results []checks.Result) string {
	t.Helper()
	doc := Build(target(t, "http://192.168.1.25:8096"), results, runStart, time.Second)
	var out strings.Builder
	if err := WriteFixScript(&out, doc, ScriptOptions{GOOS: goos, Command: "reachdoc --fix-script http://192.168.1.25:8096"}); err != nil {
		t.Fatalf("WriteFixScript: %v", err)
	}
	return out.String()
}

func blockedFirewall() checks.Result {
	return checks.Result{
		ID: "local_firewall", Title: "Local firewall", Status: checks.StatusFail,
		Summary: "The local firewall (ufw) is blocking inbound TCP port 8096.",
		Fix: []string{
			"sudo ufw allow 8096/tcp",
			"That rule is lost on reboot; add it to /etc/nftables.conf to keep it.",
		},
	}
}

func TestWriteFixScriptEmitsTheCommandsAndCommentsTheProse(t *testing.T) {
	got := fixScript(t, "linux", []checks.Result{blockedFirewall()})

	if !strings.HasPrefix(got, "#!/bin/sh\n") {
		t.Errorf("the script does not begin with a shebang:\n%s", got)
	}
	if !strings.Contains(got, "\nsudo ufw allow 8096/tcp\n") {
		t.Errorf("the command is not on a line of its own:\n%s", got)
	}
	if !strings.Contains(got, "# That rule is lost on reboot") {
		t.Errorf("the prose was not commented:\n%s", got)
	}
	for _, want := range []string{
		"1. Local firewall  [FAIL]",
		"The local firewall (ufw) is blocking inbound TCP port 8096.",
		"set -eu",
		"PORT='8096'",
		"reachdoc --fix-script http://192.168.1.25:8096",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the script does not contain %q\n---\n%s", want, got)
		}
	}
}

// The whole safety model is in the header, so it is worth a test of its own.
func TestWriteFixScriptSaysItWasNotRun(t *testing.T) {
	got := fixScript(t, "linux", []checks.Result{blockedFirewall()})
	flowed := strings.Join(strings.Fields(got), " ")
	for _, want := range []string{
		"reachdoc did not run any of this, and will not",
		"Read every line before you run it",
	} {
		if !strings.Contains(flowed, want) {
			t.Errorf("the header does not say %q\n---\n%s", want, got)
		}
	}
}

// "Docker publishes to loopback ..." begins with the name of a program and is
// a sentence. Emitting it as a command would produce a script that fails on
// line one, and the mistake has to point the other way: anything unrecognised
// is a comment.
func TestWriteFixScriptNeverTurnsASentenceIntoACommand(t *testing.T) {
	got := fixScript(t, "linux", []checks.Result{{
		ID: "local_listener", Title: "Local listener", Status: checks.StatusFail,
		Summary: "Port 8096 is bound to loopback only.",
		Fix: []string{
			"Docker publishes to loopback when the host address is given explicitly: -p 127.0.0.1:8096:8096 only listens locally. Use -p 8096:8096 instead.",
			"Change the service's listen address from 127.0.0.1 to 0.0.0.0, then restart it.",
			"sudo systemctl restart jellyfin",
		},
	}})

	for _, line := range strings.Split(got, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "set -eu"), strings.HasPrefix(trimmed, "PORT="), strings.HasPrefix(trimmed, "HOST="):
		case trimmed == "sudo systemctl restart jellyfin":
		default:
			t.Errorf("prose reached the script as a command: %q", trimmed)
		}
	}
}

func TestWriteFixScriptKeepsAConfigurationSnippetIntact(t *testing.T) {
	got := fixScript(t, "linux", []checks.Result{{
		ID: "service", Title: "Service preset", Status: checks.StatusWarn,
		Summary: "Home Assistant behind a proxy.",
		Fix:     []string{"http:\n  use_x_forwarded_for: true\n  trusted_proxies:\n    - 192.168.1.10"},
	}})

	for _, want := range []string{"#   http:", "#     use_x_forwarded_for: true", "#       - 192.168.1.10"} {
		if !strings.Contains(got, want) {
			t.Errorf("the snippet lost its shape, want a line %q\n---\n%s", want, got)
		}
	}
}

func TestWriteFixScriptOnWindowsIsPowerShell(t *testing.T) {
	got := fixScript(t, "windows", []checks.Result{{
		ID: "local_firewall", Title: "Local firewall", Status: checks.StatusFail,
		Summary: "The Windows firewall is blocking inbound TCP port 8096.",
		Fix: []string{
			`New-NetFirewallRule -DisplayName "Allow TCP 8096" -Direction Inbound -Protocol TCP -LocalPort 8096 -Action Allow`,
			"Run that in an elevated PowerShell.",
		},
	}})

	if strings.Contains(got, "#!/bin/sh") || strings.Contains(got, "set -eu") {
		t.Errorf("a POSIX script was written for Windows:\n%s", got)
	}
	if !strings.Contains(got, "$ErrorActionPreference = 'Stop'") {
		t.Errorf("no PowerShell strict mode:\n%s", got)
	}
	if !strings.Contains(got, "\nNew-NetFirewallRule -DisplayName") {
		t.Errorf("the cmdlet is not on a line of its own:\n%s", got)
	}
	if !strings.Contains(got, "# Run that in an elevated PowerShell.") {
		t.Errorf("the prose was not commented:\n%s", got)
	}
	if !strings.Contains(got, "$PORT = '8096'") {
		t.Errorf("no PowerShell variable:\n%s", got)
	}
}

func TestWriteFixScriptWithNothingToFix(t *testing.T) {
	got := fixScript(t, "linux", []checks.Result{
		{ID: "http", Title: "HTTP response", Status: checks.StatusPass, Summary: "answered 200 OK"},
	})

	if !strings.Contains(got, "found nothing that needs a command") {
		t.Errorf("an empty script has to say why it is empty:\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") ||
			strings.HasPrefix(trimmed, "set -eu") || strings.HasPrefix(trimmed, "PORT=") || strings.HasPrefix(trimmed, "HOST=") {
			continue
		}
		t.Errorf("a clean run produced a command: %q", trimmed)
	}
}

// Everything reachable and the service still refusing the request: the
// preset's advice is what the script is for at that point.
func TestWriteFixScriptCarriesThePresetAdviceWhenNothingIsBroken(t *testing.T) {
	got := fixScript(t, "linux", []checks.Result{
		{ID: "service", Title: "Service preset", Status: checks.StatusPass,
			Summary: "Diagnosing nextcloud on port 443.",
			Fix:     []string{"sudo -u www-data php occ config:system:set overwriteprotocol --value=https"}},
		{ID: "http", Title: "HTTP response", Status: checks.StatusPass, Summary: "answered 200 OK"},
	})

	if !strings.Contains(got, "\nsudo -u www-data php occ config:system:set overwriteprotocol --value=https\n") {
		t.Errorf("the preset's advice did not reach the script:\n%s", got)
	}
}

// Certificate subjects and DNS names reach the report from the network, and
// the script is a file somebody opens in an editor and pastes into a terminal.
func TestWriteFixScriptSanitisesRemoteText(t *testing.T) {
	got := fixScript(t, "linux", []checks.Result{{
		ID: "tls", Title: "TLS certificate", Status: checks.StatusFail,
		Summary: "Presented by evil\033[2J.example.com",
		Fix:     []string{"sudo certbot renew\033[31m"},
	}})

	if strings.Contains(got, "\033") {
		t.Errorf("a control character reached the script: %q", got)
	}
}

func TestWriteFixScriptWrapsItsComments(t *testing.T) {
	got := fixScript(t, "linux", []checks.Result{{
		ID: "nat", Title: "NAT and CGNAT", Status: checks.StatusFail,
		Summary: strings.Repeat("a very long summary that has to wrap somewhere sensible ", 6),
		Fix:     []string{strings.Repeat("advice that goes on and on ", 12)},
	}})

	for _, line := range strings.Split(got, "\n") {
		if len(line) > 100 {
			t.Errorf("line is %d columns wide: %q", len(line), line)
		}
	}
}

// The point of generating a script rather than a list is that it can be run
// after it has been read, so it has to parse.
func TestGeneratedScriptIsValidShell(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no POSIX shell on this host to check the syntax with")
	}
	script := fixScript(t, "linux", []checks.Result{
		blockedFirewall(),
		{ID: "local_listener", Title: "Local listener", Status: checks.StatusFail,
			Summary: "Port 8096 is bound to loopback only.",
			Fix: []string{
				"Docker publishes to loopback when the host address is given explicitly: -p 127.0.0.1:8096:8096 only listens locally. Use -p 8096:8096 instead.",
				"sudo nft add rule inet filter input tcp dport 8096 accept",
				"Add to /etc/pf.conf:  pass in proto tcp from any to any port 8096",
			}},
	})

	path := filepath.Join(t.TempDir(), "fix.sh")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatalf("writing the script: %v", err)
	}
	// -n parses without running a single line, which is the only way this test
	// is allowed to touch the script at all.
	out, err := exec.Command(sh, "-n", path).CombinedOutput()
	if err != nil {
		t.Fatalf("the generated script does not parse: %v\n%s\n---\n%s", err, out, script)
	}
}

// ParseTarget applies no character-set validation to a host name, and the
// whole safety model of this feature is that the file can be read and then
// run. A quote in the host used to end the assignment and leave whatever
// followed it as a live command in a "set -eu" script -- and `sh -n` parses
// the result happily, so the repo's own syntax guard could not see it.
func TestWriteFixScriptQuotesAHostThatCarriesAQuote(t *testing.T) {
	doc := Build(target(t, `tcp://x';id;':8096`), []checks.Result{blockedFirewall()}, runStart, time.Second)
	var out strings.Builder
	if err := WriteFixScript(&out, doc, ScriptOptions{GOOS: "linux"}); err != nil {
		t.Fatalf("WriteFixScript: %v", err)
	}
	got := out.String()

	if !strings.Contains(got, `HOST='x'\'';id;'\'''`) {
		t.Errorf("the host was not escaped for the shell:\n%s", got)
	}
	if strings.Contains(got, "HOST='x';id;''") {
		t.Errorf("the script still runs id:\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "HOST=") {
			continue
		}
		if strings.Contains(trimmed, "id;") || strings.HasPrefix(trimmed, "id") {
			t.Errorf("an injected command reached a line of its own: %q", line)
		}
	}
}

// clean() deliberately keeps newlines, because a configuration snippet needs
// them. A newline in the invocation therefore used to end the "# Produced by"
// comment and leave the rest of the argv as a live line.
func TestWriteFixScriptCommentsEveryLineOfTheHeader(t *testing.T) {
	doc := Build(target(t, "tcp://192.168.1.25:8096"), []checks.Result{blockedFirewall()}, runStart, time.Second)
	var out strings.Builder
	err := WriteFixScript(&out, doc, ScriptOptions{
		GOOS:    "linux",
		Command: "reachdoc --fix-script --external-prober http://x\nrm -rf /tmp/PWNED --public-ip 203.0.113.10 tcp://127.0.0.1:8096",
	})
	if err != nil {
		t.Fatalf("WriteFixScript: %v", err)
	}
	got := out.String()

	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "rm ") {
			t.Errorf("the second line of the invocation is a live command: %q\n---\n%s", line, got)
		}
	}
	if !strings.Contains(got, "# rm -rf /tmp/PWNED") {
		t.Errorf("the wrapped remainder was not commented:\n%s", got)
	}
}

// $Host is a read-only PowerShell automatic variable, and the script sets
// $ErrorActionPreference = 'Stop' before it, so assigning it aborted the whole
// script on its third line -- before any remediation ran.
func TestWriteFixScriptDoesNotAssignAPowerShellAutomaticVariable(t *testing.T) {
	got := fixScript(t, "windows", []checks.Result{blockedFirewall()})

	for _, line := range strings.Split(got, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trimmed), "$host ") || strings.HasPrefix(strings.ToLower(trimmed), "$host=") {
			t.Errorf("the script assigns the read-only automatic variable $Host: %q", line)
		}
	}
	if !strings.Contains(got, "$REACHDOC_HOST = '192.168.1.25'") {
		t.Errorf("the target's host is not recorded at all:\n%s", got)
	}
}

// PowerShell escapes a single quote by doubling it, not with a backslash.
func TestWriteFixScriptQuotesForPowerShell(t *testing.T) {
	doc := Build(target(t, `tcp://x'y:8096`), nil, runStart, time.Second)
	var out strings.Builder
	if err := WriteFixScript(&out, doc, ScriptOptions{GOOS: "windows"}); err != nil {
		t.Fatalf("WriteFixScript: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "$REACHDOC_HOST = 'x''y'") {
		t.Errorf("the host was not escaped for PowerShell:\n%s", got)
	}
}
