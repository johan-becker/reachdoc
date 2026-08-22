package main

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/johan-becker/reachdoc/internal/checks"
	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
	"github.com/johan-becker/reachdoc/internal/report"
)

// runWatch drives the loop with a tick channel of its own, so the whole
// feature is exercised without a clock and without waiting for one. An
// unbuffered channel makes it deterministic: a send returns only once the loop
// has taken the tick, and the next send blocks until the run it started has
// finished and the loop is back at its select.
func runWatch(t *testing.T, ticks int, mutate func(run int, env *checks.Env)) (string, int) {
	t.Helper()
	var errOut strings.Builder
	opts, err := parseArgs([]string{"--watch=30s", "http://media.example.com:8096"}, &errOut)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}

	runs := 0
	factory := func(o *options) (*checks.Env, error) {
		runs++
		run := runs
		return fakeEnv(func(env *checks.Env) { mutate(run, env) })(o)
	}

	var out strings.Builder
	tick := make(chan time.Time)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- watchLoop(ctx, &out, opts, factory, tick, func() time.Time { return fixedNow })
	}()
	for i := 0; i < ticks; i++ {
		tick <- fixedNow
	}
	// Closing rather than cancelling: the loop only notices a closed ticker
	// once it is back at its select, which is after the run the last tick
	// started has finished. Cancelling would interrupt that run instead.
	close(tick)
	code := <-done
	return out.String(), code
}

func blockedFirewall(env *checks.Env) {
	env.Firewall = &fake.Firewall{List: []netprobe.FirewallStatus{{
		Tool: "ufw", Present: true, Active: netprobe.Yes, PortAllowed: netprobe.No,
		DefaultInboundDeny: netprobe.Yes,
		Summary:            "ufw is active and has no rule for 8096/tcp.",
	}}}
}

func TestWatchPrintsABaselineAndThenOnlyTransitions(t *testing.T) {
	got, code := runWatch(t, 3, func(run int, env *checks.Env) {
		if run == 3 {
			blockedFirewall(env)
		}
	})

	if !strings.Contains(got, "watching http://media.example.com:8096/ every 30s") {
		t.Errorf("no header:\n%s", got)
	}
	if !strings.Contains(got, "baseline") {
		t.Errorf("no baseline:\n%s", got)
	}
	if !strings.Contains(got, "local_firewall   pass -> fail") {
		t.Errorf("the transition into the failure is missing:\n%s", got)
	}
	if !strings.Contains(got, "local_firewall   fail -> pass") {
		t.Errorf("the transition back out is missing:\n%s", got)
	}
	if !strings.Contains(got, "verdict          pass -> fail") || !strings.Contains(got, "verdict          fail -> pass") {
		t.Errorf("the verdict transitions are missing:\n%s", got)
	}
	if !strings.Contains(got, "stopped after 4 runs and 4 transitions") {
		t.Errorf("no closing line:\n%s", got)
	}
	// The last run was healthy again, so the loop's exit code is the clean one.
	if code != report.ExitOK {
		t.Errorf("exit = %d, want %d", code, report.ExitOK)
	}
}

// A quiet screen is the finding: a watch that reprinted the whole report every
// interval would bury the one line that changed.
func TestWatchSaysNothingWhileNothingChanges(t *testing.T) {
	got, _ := runWatch(t, 4, func(int, *checks.Env) {})

	lines := nonEmptyLines(got)
	if len(lines) != 3 {
		t.Errorf("five identical runs printed %d lines, want a header, a baseline and the closing line:\n%s", len(lines), got)
	}
	if strings.Contains(got, "->") {
		t.Errorf("a transition was reported when nothing moved:\n%s", got)
	}
	if !strings.Contains(got, "stopped after 5 runs and 0 transitions") {
		t.Errorf("closing line = %q", lines[len(lines)-1])
	}
}

// When an early check fails, every later one becomes blocked. Sixteen "pass ->
// blocked" lines would bury the one line that matters.
func TestWatchDoesNotReportTheCascade(t *testing.T) {
	got, _ := runWatch(t, 1, func(run int, env *checks.Env) {
		if run == 2 {
			env.Listeners = &fake.Listeners{List: []netprobe.Listener{
				fake.Listening("127.0.0.1:8096", 4242, "jellyfin"),
			}}
		}
	})

	if !strings.Contains(got, "local_listener   pass -> fail") {
		t.Fatalf("the cause is missing:\n%s", got)
	}
	if strings.Contains(got, "-> blocked") {
		t.Errorf("the cascade was reported:\n%s", got)
	}
	if !strings.Contains(got, "stopped after 2 runs and 2 transitions") {
		t.Errorf("only the cause and the verdict are transitions:\n%s", got)
	}
}

func TestWatchReportsAWiringFailureRatherThanLooping(t *testing.T) {
	var errOut strings.Builder
	opts, err := parseArgs([]string{"--watch=30s", "http://media.example.com:8096"}, &errOut)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	var out strings.Builder
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code := watchLoop(ctx, &out, opts, func(*options) (*checks.Env, error) {
		return nil, errNoIPv6
	}, nil, func() time.Time { return fixedNow })

	if code != report.ExitUsage {
		t.Errorf("exit = %d, want %d", code, report.ExitUsage)
	}
	if !strings.Contains(out.String(), "no endpoint reported an IPv6 address") {
		t.Errorf("the error is not reported:\n%s", out.String())
	}
}

func TestInterestingTransition(t *testing.T) {
	tests := []struct {
		before, after checks.Status
		want          bool
	}{
		{checks.StatusPass, checks.StatusFail, true},
		{checks.StatusFail, checks.StatusPass, true},
		{checks.StatusPass, checks.StatusWarn, true},
		{checks.StatusSkip, checks.StatusPass, true},
		{checks.StatusPass, checks.StatusPass, false},
		{checks.StatusPass, checks.StatusBlocked, false},
		{checks.StatusBlocked, checks.StatusPass, false},
		{checks.StatusBlocked, checks.StatusBlocked, false},
	}
	for _, tc := range tests {
		if got := interestingTransition(tc.before, tc.after); got != tc.want {
			t.Errorf("interestingTransition(%s, %s) = %v, want %v", tc.before, tc.after, got, tc.want)
		}
	}
}

func TestOneLineStaysOneLine(t *testing.T) {
	got := oneLine("a summary\nwith a newline\tand a tab")
	if strings.ContainsAny(got, "\n\t") {
		t.Errorf("oneLine kept a line break: %q", got)
	}
	long := oneLine(strings.Repeat("word ", 60))
	if len(long) > 96 {
		t.Errorf("oneLine returned %d columns", len(long))
	}
	if !strings.HasSuffix(long, "...") {
		t.Errorf("a truncated line has to say so: %q", long)
	}
}

// A watch runs unattended for hours, and its scrollback is the artefact. A
// certificate subject must not be able to repaint it.
func TestWatchOutputIsSanitised(t *testing.T) {
	got := oneLine("presented by evil\033[2J.example.com")
	if strings.Contains(got, "\033") {
		t.Errorf("a control character survived: %q", got)
	}
}

func TestWatchRejectsAnIntervalTooShortToMeanAnything(t *testing.T) {
	var out, errOut strings.Builder
	code := run([]string{"--watch=1s", "media.example.com"}, &out, &errOut, fakeEnv(nil))
	if code != report.ExitUsage {
		t.Fatalf("exit = %d, want %d", code, report.ExitUsage)
	}
	if !strings.Contains(errOut.String(), "minimum") {
		t.Errorf("stderr = %q", errOut.String())
	}
}

func TestWatchWithJSONOrAScriptIsAUsageError(t *testing.T) {
	for _, args := range [][]string{
		{"--watch=30s", "--json", "media.example.com"},
		{"--watch=30s", "--fix-script", "media.example.com"},
	} {
		var out, errOut strings.Builder
		if code := run(args, &out, &errOut, fakeEnv(nil)); code != report.ExitUsage {
			t.Errorf("%v: exit = %d, want %d", args, code, report.ExitUsage)
		}
	}
}

func TestPlural(t *testing.T) {
	if plural(1, "run") != "1 run" || plural(0, "run") != "0 runs" || plural(2, "transition") != "2 transitions" {
		t.Errorf("plural is wrong: %q %q %q", plural(1, "run"), plural(0, "run"), plural(2, "transition"))
	}
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

// newEnv performs no I/O, so a failure there is permanent. Retrying it every
// interval would print the same line until somebody noticed.
func TestWatchStopsRatherThanRepeatingAPermanentError(t *testing.T) {
	var errOut strings.Builder
	opts, err := parseArgs([]string{"--watch=30s", "http://media.example.com:8096"}, &errOut)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	var out strings.Builder
	tick := make(chan time.Time)
	code := watchLoop(context.Background(), &out, opts, func(*options) (*checks.Env, error) {
		return nil, errNoIPv6
	}, tick, func() time.Time { return fixedNow })

	if code != report.ExitUsage {
		t.Errorf("exit = %d, want %d", code, report.ExitUsage)
	}
	if n := strings.Count(out.String(), "no endpoint reported an IPv6 address"); n != 1 {
		t.Errorf("the error was printed %d times, want once", n)
	}
}

// A watch is a log that runs unattended for hours, and the text in it comes
// from the network: certificate subjects, internationalised names, an external
// prober's answer. Cutting the line by byte splits a multi-byte rune in half
// and writes invalid UTF-8 into the scrollback.
func TestOneLineCutsOnARuneBoundary(t *testing.T) {
	// Ninety-six runes of three bytes each: the cut lands mid-rune unless it
	// counts runes.
	got := oneLine(strings.Repeat("ä", 200))

	if !utf8.ValidString(got) {
		t.Fatalf("oneLine produced invalid UTF-8: %q", got)
	}
	if n := utf8.RuneCountInString(got); n != 96 {
		t.Errorf("oneLine returned %d runes, want the 96 column limit counted in runes", n)
	}
	if !strings.HasSuffix(got, "...") {
		t.Errorf("a truncated line has to say so: %q", got)
	}

	// The control characters sanitise replaces are three bytes each too.
	replaced := oneLine(strings.Repeat("a\x01", 200))
	if !utf8.ValidString(replaced) {
		t.Errorf("a sanitised line was cut mid-rune: %q", replaced)
	}
}

// The watch baseline reports the same counts as the report's closing line,
// and it inherited the same conflation of "does not apply" with "an earlier
// step failed".
func TestWatchBaselineCountsSkippedApartFromNotRun(t *testing.T) {
	doc := report.Build(
		checks.Target{Host: "media.example.com", Port: 8096, Scheme: "tcp"},
		[]checks.Result{
			{ID: "a", Status: checks.StatusPass, Summary: "fine"},
			{ID: "b", Status: checks.StatusWarn, Summary: "odd"},
			{ID: "c", Status: checks.StatusSkip, Summary: "does not apply"},
			{ID: "d", Status: checks.StatusSkip, Summary: "does not apply either"},
		},
		time.Now(), time.Second)

	got := summaryOf(doc)
	if got != "4 checks, 1 passed, 1 warning(s), 2 skipped" {
		t.Errorf("summaryOf = %q, want the skipped steps named as skipped", got)
	}
	if strings.Contains(got, "not run") {
		t.Errorf("nothing was stopped by a failure, so nothing is \"not run\": %q", got)
	}
}
