package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/johan-becker/reachdoc/internal/checks"
	"github.com/johan-becker/reachdoc/internal/report"
)

// A feature nobody can find is a feature nobody has. These tests hold the two
// places a user looks -- the built-in help and the README -- against the
// program itself, so that a flag or a check added later cannot ship
// undocumented.

// flagLine matches the name flag.PrintDefaults gives each flag, which is the
// only place the complete list of flags exists at run time.
var flagLine = regexp.MustCompile(`(?m)^  -([a-zA-Z][a-zA-Z0-9-]*)`)

func helpText(t *testing.T) string {
	t.Helper()
	var out, errOut strings.Builder
	if code := run([]string{"--help"}, &out, &errOut, fakeEnv(nil)); code != 0 {
		t.Fatalf("--help exit = %d", code)
	}
	return errOut.String()
}

func readme(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatalf("reading the README: %v", err)
	}
	return string(body)
}

func flagNames(t *testing.T, help string) []string {
	t.Helper()
	matches := flagLine.FindAllStringSubmatch(help, -1)
	if len(matches) == 0 {
		t.Fatalf("no flags found in the help:\n%s", help)
	}
	names := make([]string, 0, len(matches))
	for _, m := range matches {
		names = append(names, m[1])
	}
	return names
}

func TestEveryFlagIsDocumentedInTheREADME(t *testing.T) {
	body := readme(t)
	for _, name := range flagNames(t, helpText(t)) {
		// The README writes flags as code spans, with the argument's
		// placeholder after the name where there is one.
		if !strings.Contains(body, "`--"+name) {
			t.Errorf("--%s is a flag reachdoc accepts and the README never mentions it", name)
		}
	}
}

func TestEveryCheckIsDiscoverableFromTheHelpAndTheREADME(t *testing.T) {
	help := helpText(t)
	body := readme(t)
	for _, c := range checks.Chain() {
		if !strings.Contains(help, c.ID()) {
			t.Errorf("check %q is in the chain and not in --help, so nobody can find it or pass it to --explain", c.ID())
		}
		if !strings.Contains(help, c.Title()) {
			t.Errorf("check %q prints the title %q, which --help does not show", c.ID(), c.Title())
		}
		if !strings.Contains(body, "`"+c.ID()+"`") {
			t.Errorf("check %q is in the chain and the README never names its id", c.ID())
		}
	}
}

// The help lists the chain because it is generated from the chain. If that ever
// becomes a hand-written list, this fails the moment the two disagree.
func TestHelpListsTheChainInOrder(t *testing.T) {
	help := helpText(t)
	at := 0
	for _, c := range checks.Chain() {
		i := strings.Index(help[at:], c.ID())
		if i < 0 {
			t.Fatalf("check %q is missing from the help after position %d", c.ID(), at)
		}
		at += i + len(c.ID())
	}
}

// The README's headline transcript is introduced with the word "verbatim", and
// a reader checks the tool against it. Its closing tally once claimed a
// composition the reporter cannot produce -- one failure and seventeen not run,
// when the preset line right above it had plainly skipped. This counts the
// glyphs of every transcript that ends in a tally, feeds those statuses through
// the real reporter, and requires the line it prints to be the line the README
// shows. No socket is opened, so it runs in the empty network namespace CI uses.

// glyphStatus maps the report's status glyphs back to the statuses that print
// them. It is the inverse of the legend in section 3 of the README.
var glyphStatus = map[string]checks.Status{
	"+": checks.StatusPass,
	"!": checks.StatusWarn,
	"x": checks.StatusFail,
	"-": checks.StatusSkip,
	".": checks.StatusBlocked,
}

var (
	consoleBlock = regexp.MustCompile("(?s)```console\n(.*?)```")
	// A check line is one space, the glyph, two spaces, then the title.
	// Supporting detail is indented far further and cannot match.
	glyphRow = regexp.MustCompile(`(?m)^ ([-+!x.])  \S`)
	tallyRow = regexp.MustCompile(`(?m)^\d+ checks(?:, [^\n]*?)?  \(exit \d+\)$`)
)

func TestEveryREADMETranscriptTallyMatchesItsOwnGlyphs(t *testing.T) {
	blocks := consoleBlock.FindAllStringSubmatch(readme(t), -1)
	if len(blocks) == 0 {
		t.Fatal("no ```console blocks in the README; this test is watching nothing")
	}

	target, err := checks.ParseTarget("http://127.0.0.1:8096", 0)
	if err != nil {
		t.Fatalf("parsing the transcript's target: %v", err)
	}

	checked := 0
	for _, block := range blocks {
		body := block[1]
		want := tallyRow.FindString(body)
		if want == "" {
			continue
		}
		rows := glyphRow.FindAllStringSubmatch(body, -1)
		if len(rows) == 0 {
			t.Errorf("a transcript ends in %q and shows no check lines at all", want)
			continue
		}

		results := make([]checks.Result, 0, len(rows))
		for i, row := range rows {
			results = append(results, checks.Result{
				ID:     fmt.Sprintf("step_%d", i),
				Title:  fmt.Sprintf("Step %d", i),
				Status: glyphStatus[row[1]],
			})
		}

		var out strings.Builder
		doc := report.Build(target, results, time.Unix(0, 0).UTC(), time.Second)
		if err := report.WriteText(&out, doc, report.Options{Width: 96}); err != nil {
			t.Fatalf("rendering the reconstructed report: %v", err)
		}
		got := tallyRow.FindString(out.String())
		if got != want {
			t.Errorf("the README transcript closes with\n  %q\nbut %d check lines with those glyphs make the reporter print\n  %q",
				want, len(rows), got)
		}
		checked++
	}

	if checked == 0 {
		t.Fatal("no README transcript ends in a tally line; the pattern has drifted")
	}
}
