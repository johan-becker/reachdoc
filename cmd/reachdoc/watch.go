package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/johan-becker/reachdoc/internal/checks"
	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/report"
)

// watchLoop re-runs the whole chain on an interval and prints only what
// changed.
//
// It exists for the problem that a single run cannot diagnose at all: the one
// that is intermittent. A link that flaps, a DHCP lease that moves at four in
// the morning, a firewall rule some other tool rewrites every few minutes, an
// ISP that drops the session nightly. Running reachdoc by hand catches those
// only by luck, and a full report every thirty seconds is a wall of text in
// which the one line that changed is invisible.
//
// So the baseline is printed once and everything after it is a transition:
// one line per check whose status actually moved, with a timestamp. Nothing is
// printed when nothing changed, which means a quiet screen is itself the
// finding.
func watchLoop(ctx context.Context, stdout io.Writer, opts *options, newEnv envFactory, tick <-chan time.Time, now func() time.Time) int {
	w := &watcher{out: stdout, now: now, opts: opts, newEnv: newEnv}

	fmt.Fprintf(stdout, "reachdoc %s  watching %s every %s. Only changes are printed.\n",
		netprobe.Version, opts.parsedTarget, opts.watch)

	code := w.once(ctx)
	if w.failed {
		// newEnv performs no I/O, so a failure there is a permanent one.
		// Retrying it every interval would print the same line for ever.
		return code
	}
	for {
		select {
		case <-ctx.Done():
			// Ctrl-C. The run in progress, if any, has already finished:
			// checks.Run stops at the cancelled context and reports what it
			// completed.
			w.finish()
			return code
		case _, ok := <-tick:
			// A closed ticker means the caller is finished with the watch,
			// which is how the tests end a loop without racing a run that has
			// already started. A live ticker never closes.
			if !ok || ctx.Err() != nil {
				w.finish()
				return code
			}
			code = w.once(ctx)
		}
	}
}

// watcher holds what one transition needs: the previous run's statuses, and
// the counters the closing line reports.
type watcher struct {
	out    io.Writer
	now    func() time.Time
	opts   *options
	newEnv envFactory

	previous    map[string]checks.Status
	lastVerdict checks.Status
	runs        int
	transitions int
	failed      bool
}

// once runs the chain and prints whatever moved since the run before it.
func (w *watcher) once(ctx context.Context) int {
	env, err := w.newEnv(w.opts)
	if err != nil {
		w.event("reachdoc", "", "", err.Error())
		w.failed = true
		return report.ExitUsage
	}

	started := time.Now()
	results := checks.Run(ctx, env, checks.Chain())
	doc := report.Build(env.Target, results, started, time.Since(started))
	w.runs++

	current := make(map[string]checks.Status, len(results))
	for _, res := range results {
		current[res.ID] = res.Status
	}

	if w.previous == nil {
		w.previous = current
		w.lastVerdict = doc.Verdict.Status
		w.event("baseline", "", string(doc.Verdict.Status), summaryOf(doc))
		return doc.ExitCode
	}

	for _, res := range results {
		before, existed := w.previous[res.ID]
		if !existed || !interestingTransition(before, res.Status) {
			continue
		}
		w.transitions++
		w.event(res.ID, string(before), string(res.Status), res.Summary)
	}
	if doc.Verdict.Status != w.lastVerdict {
		w.transitions++
		w.event("verdict", string(w.lastVerdict), string(doc.Verdict.Status), doc.Verdict.Cause)
		w.lastVerdict = doc.Verdict.Status
	}

	w.previous = current
	return doc.ExitCode
}

func (w *watcher) finish() {
	fmt.Fprintf(w.out, "%s  stopped after %s and %s.\n",
		w.timestamp(), plural(w.runs, "run"), plural(w.transitions, "transition"))
}

// event prints one line. A watch is a log: one line per event, the id in a
// fixed column, so that grep and a scrollback are enough to read it.
func (w *watcher) event(id, from, to, text string) {
	change := to
	if from != "" {
		change = from + " -> " + to
	}
	line := fmt.Sprintf("%s  %-16s %-16s %s", w.timestamp(), id, change, oneLine(text))
	fmt.Fprintln(w.out, strings.TrimRight(line, " "))
}

func (w *watcher) timestamp() string {
	now := time.Now
	if w.now != nil {
		now = w.now
	}
	return now().Format("15:04:05")
}

// interestingTransition decides which status changes are worth a line.
//
// A check that becomes blocked has not changed: the check before it failed,
// and that failure is already on the line above. Printing sixteen "pass ->
// blocked" lines after every flap would bury it, and printing sixteen "blocked
// -> pass" lines on recovery would bury the recovery.
func interestingTransition(before, after checks.Status) bool {
	if before == after {
		return false
	}
	return before != checks.StatusBlocked && after != checks.StatusBlocked
}

func summaryOf(doc report.Document) string {
	s := doc.Summary
	parts := []string{fmt.Sprintf("%d checks", s.Total)}
	if s.Pass > 0 {
		parts = append(parts, fmt.Sprintf("%d passed", s.Pass))
	}
	if s.Warn > 0 {
		parts = append(parts, fmt.Sprintf("%d warning(s)", s.Warn))
	}
	if s.Fail > 0 {
		parts = append(parts, fmt.Sprintf("%d failed", s.Fail))
	}
	// The same distinction the report's closing line makes: a step that does
	// not apply is skipped, a step an earlier failure stopped is not run.
	if s.Skip > 0 {
		parts = append(parts, fmt.Sprintf("%d skipped", s.Skip))
	}
	if s.Blocked > 0 {
		parts = append(parts, fmt.Sprintf("%d not run", s.Blocked))
	}
	return strings.Join(parts, ", ")
}

// oneLine flattens and shortens text so that a transition stays one line, and
// strips the control characters a remote name could carry into it.
//
// The cut is on a rune boundary. sanitise replaces every control character
// with U+FFFD, which is three bytes, and a certificate subject or an IDN
// brings its own multi-byte runes: slicing the string by byte splits one of
// them in half and emits invalid UTF-8 into a log that runs unattended for
// hours. Counting runes is also what makes the column limit mean columns.
func oneLine(text string) string {
	flat := strings.Join(strings.Fields(sanitise(text)), " ")
	const limit = 96
	if utf8.RuneCountInString(flat) <= limit {
		return flat
	}
	runes := []rune(flat)
	return string(runes[:limit-3]) + "..."
}

// sanitise removes control characters from text that arrived over the network.
// A watch runs unattended for hours and its output is the thing somebody scrolls
// back through, so a certificate subject must not be able to repaint it.
func sanitise(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f:
			return '�'
		default:
			return r
		}
	}, s)
}

func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
