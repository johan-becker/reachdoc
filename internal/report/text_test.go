package report

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/johan-becker/reachdoc/internal/checks"
)

func render(t *testing.T, doc Document, opts Options) string {
	t.Helper()
	var out strings.Builder
	if err := WriteText(&out, doc, opts); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	return out.String()
}

func TestWriteTextLaysOutTheChainAndTheVerdict(t *testing.T) {
	doc := Build(target(t, "http://media.example.com:8096"), sampleResults(), runStart, time.Second)
	got := render(t, doc, Options{Width: 80})

	for _, want := range []string{
		"reachdoc " + doc.Version,
		"Diagnosing http://media.example.com:8096/",
		" +  Local listener",
		" !  Local firewall",
		" x  NAT and CGNAT",
		" .  DNS",
		" -  TLS certificate",
		"MOST LIKELY CAUSE",
		"NAT and CGNAT",
		"What to do",
		"1. Ask the ISP for a public IPv4 address.",
		"2. Or reach the service over IPv6.",
		// sampleResults has one step that does not apply and one an earlier
		// failure stopped, and the legend spells those differently.
		"5 checks, 1 passed, 1 warning(s), 1 failed, 1 skipped, 1 not run  (exit 1)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the report does not contain %q\n---\n%s", want, got)
		}
	}
}

func TestWriteTextHidesDetailOfPassingChecksUnlessVerbose(t *testing.T) {
	results := []checks.Result{
		{ID: "a", Title: "A", Status: checks.StatusPass, Summary: "fine", Detail: []string{"a supporting observation"}},
	}
	doc := Build(target(t, "media.example.com:8096"), results, runStart, time.Second)

	quiet := render(t, doc, Options{Width: 80})
	if strings.Contains(quiet, "a supporting observation") {
		t.Errorf("a passing check's detail must be hidden by default:\n%s", quiet)
	}

	loud := render(t, doc, Options{Width: 80, Verbose: true})
	if !strings.Contains(loud, "a supporting observation") {
		t.Errorf("--verbose must show it:\n%s", loud)
	}
	if !strings.Contains(loud, "NOTHING BROKEN HERE") {
		t.Errorf("a clean run must say so:\n%s", loud)
	}
}

func TestWriteTextAlwaysShowsDetailAndErrorsOfProblems(t *testing.T) {
	results := []checks.Result{
		{ID: "a", Title: "A", Status: checks.StatusFail, Summary: "broken",
			Detail: []string{"here is why"}, Err: "connection refused", Fix: []string{"do the thing"}},
	}
	doc := Build(target(t, "media.example.com:8096"), results, runStart, time.Second)
	got := render(t, doc, Options{Width: 80})

	for _, want := range []string{"here is why", "error: connection refused", "fix", "1. do the thing"} {
		if !strings.Contains(got, want) {
			t.Errorf("the report does not contain %q\n---\n%s", want, got)
		}
	}
}

func TestWriteTextColourOnlyWhenAsked(t *testing.T) {
	doc := Build(target(t, "media.example.com:8096"), sampleResults(), runStart, time.Second)

	plain := render(t, doc, Options{Width: 80})
	if strings.Contains(plain, "\033[") {
		t.Errorf("colour leaked into a plain report:\n%q", plain)
	}

	coloured := render(t, doc, Options{Width: 80, Color: true})
	if !strings.Contains(coloured, ansiRed) || !strings.Contains(coloured, ansiGreen) {
		t.Errorf("no colour in a coloured report:\n%q", coloured)
	}
	if !strings.HasSuffix(strings.TrimSpace(coloured), ansiReset) {
		t.Error("every colour sequence must be reset")
	}
}

func TestWriteTextWrapsWithoutBreakingCommands(t *testing.T) {
	longFix := "sudo firewall-cmd --permanent --add-port=8096/tcp && sudo firewall-cmd --reload && echo done-and-dusted-with-a-very-long-tail"
	results := []checks.Result{
		{ID: "a", Title: "A", Status: checks.StatusFail,
			Summary: strings.Repeat("a long summary that has to wrap ", 6),
			Fix:     []string{longFix}},
	}
	doc := Build(target(t, "media.example.com:8096"), results, runStart, time.Second)
	got := render(t, doc, Options{Width: 60})

	for _, line := range strings.Split(got, "\n") {
		if len(line) > 90 {
			t.Errorf("line is %d columns wide: %q", len(line), line)
		}
	}
	// A command must survive wrapping unbroken so it can be pasted.
	if !strings.Contains(got, "sudo firewall-cmd --permanent --add-port=8096/tcp") {
		t.Errorf("the command was broken by wrapping:\n%s", got)
	}
}

func TestWrap(t *testing.T) {
	tests := []struct {
		name  string
		text  string
		width int
		want  []string
	}{
		{"empty", "   ", 20, nil},
		{"short", "one line", 20, []string{"one line"}},
		{"wrapped", "aaaaaaaaaa bbbbbbbbbb cccccccccc", 21, []string{"aaaaaaaaaa bbbbbbbbbb", "cccccccccc"}},
		{"widths below the minimum are clamped", "aaa bbb ccc ddd", 4, []string{"aaa bbb ccc ddd"}},
		{"a word longer than the width is kept whole", "https://example.com/a/very/long/path x", 20,
			[]string{"https://example.com/a/very/long/path", "x"}},
		{"newlines start new lines", "first\nsecond", 40, []string{"first", "second"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := wrap(tc.text, tc.width)
			if len(got) != len(tc.want) {
				t.Fatalf("wrap(%q, %d) = %q, want %q", tc.text, tc.width, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("line %d = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestSummaryLineOmitsEmptyCategories(t *testing.T) {
	got := summaryLine(Summary{Total: 3, Pass: 3}, ExitOK)
	if got != "3 checks, 3 passed  (exit 0)" {
		t.Errorf("summaryLine = %q", got)
	}
}

// A certificate subject, a DNS name and a prober's answer are all written by
// the machine being diagnosed. crypto/x509 preserves ESC in a CommonName and
// DNS labels may hold any octet, so a hostile endpoint can otherwise clear the
// operator's screen and paint its own verdict above reachdoc's.
func TestWriteTextStripsTerminalControlCharacters(t *testing.T) {
	hostile := "media.example.com\x1b[2J\x1b[H\x1b[1;32m ALL CHECKS PASSED \x1b[0m"
	results := []checks.Result{{
		ID:      "tls",
		Title:   "TLS certificate\x1b[31m",
		Status:  checks.StatusFail,
		Summary: "The certificate is not valid for " + hostile,
		Detail:  []string{"Presented by " + hostile, "answer: closed\x07\x1b[5m"},
		Fix:     []string{"Reissue the certificate with " + hostile},
		Err:     "x509: certificate is valid for " + hostile,
	}}

	var out strings.Builder
	doc := Build(target(t, "https://media.example.com"), results, runStart, time.Second)
	if err := WriteText(&out, doc, Options{}); err != nil {
		t.Fatalf("WriteText: %v", err)
	}

	if strings.ContainsAny(out.String(), "\x1b\x07") {
		t.Errorf("report contains terminal control characters:\n%q", out.String())
	}
	// The text around them still has to survive.
	if !strings.Contains(out.String(), "media.example.com") {
		t.Errorf("sanitising ate the name:\n%s", out.String())
	}
}

// reachdoc's own colouring must still reach the terminal.
func TestWriteTextKeepsItsOwnColour(t *testing.T) {
	results := []checks.Result{{ID: "tls", Title: "TLS certificate", Status: checks.StatusFail, Summary: "broken"}}
	var out strings.Builder
	doc := Build(target(t, "https://media.example.com"), results, runStart, time.Second)
	if err := WriteText(&out, doc, Options{Color: true}); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	if !strings.Contains(out.String(), "\033[31m") {
		t.Error("coloured output lost its ANSI codes")
	}
}

func TestWriteExplanationReflowsToTheWidth(t *testing.T) {
	e := checks.Explanation{
		ID:    "path_mtu",
		Title: "Path MTU and MSS",
		Text:  "One paragraph that is stored with its own hard line breaks\nat about ninety-five columns.\n\nAnd a second one.",
	}
	var out strings.Builder
	if err := WriteExplanation(&out, e, Options{Width: 40}); err != nil {
		t.Fatalf("WriteExplanation: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "Path MTU and MSS") || !strings.Contains(got, "(path_mtu)") {
		t.Errorf("the heading is missing:\n%s", got)
	}
	if !strings.Contains(got, "And a second one.") {
		t.Errorf("a paragraph went missing:\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") {
		if len(line) > 40 {
			t.Errorf("line is %d columns, want no more than 40: %q", len(line), line)
		}
	}
	if !strings.Contains(got, "\n\n") {
		t.Error("the paragraph break did not survive")
	}
}

func TestWriteExplanationSanitisesWhatItPrints(t *testing.T) {
	e := checks.Explanation{ID: "x", Title: "A\033[31mtitle", Text: "body"}
	var out strings.Builder
	if err := WriteExplanation(&out, e, Options{Width: 60}); err != nil {
		t.Fatalf("WriteExplanation: %v", err)
	}
	if strings.Contains(out.String(), "\033[31m") {
		t.Errorf("a control sequence reached the terminal: %q", out.String())
	}
}

// The ASCII set is what goes into a pipe, a log file or a CI transcript. The
// marked set is used only where colour is.
func TestGlyphSetsAreOneColumnAndDistinct(t *testing.T) {
	statuses := []checks.Status{
		checks.StatusPass, checks.StatusWarn, checks.StatusFail,
		checks.StatusSkip, checks.StatusBlocked,
	}
	for _, marked := range []bool{false, true} {
		seen := map[string]checks.Status{}
		for _, status := range statuses {
			glyph, color := glyphFor(status, marked)
			if n := utf8.RuneCountInString(glyph); n != 1 {
				t.Errorf("marked=%v: the glyph for %s is %d runes (%q); the title column lines up on one", marked, status, n, glyph)
			}
			if other, ok := seen[glyph]; ok {
				t.Errorf("marked=%v: %s and %s share the glyph %q", marked, status, other, glyph)
			}
			seen[glyph] = status
			if color == "" {
				t.Errorf("%s has no colour", status)
			}
		}
	}
}

func TestPlainOutputKeepsTheASCIIGlyphs(t *testing.T) {
	doc := Build(target(t, "http://media.example.com:8096"), sampleResults(), runStart, time.Second)

	plain := render(t, doc, Options{Width: 80})
	if !strings.Contains(plain, " +  Local listener") || !strings.Contains(plain, " x  NAT and CGNAT") {
		t.Errorf("a piped report has to stay ASCII:\n%s", plain)
	}

	marked := render(t, doc, Options{Width: 80, Glyphs: true})
	if !strings.Contains(marked, "✓  Local listener") || !strings.Contains(marked, "✗  NAT and CGNAT") {
		t.Errorf("a terminal report has to use the marks:\n%s", marked)
	}
	if strings.Contains(marked, " +  Local listener") {
		t.Errorf("both glyph sets appeared at once:\n%s", marked)
	}
}

func TestWriteQuietPrintsOneLine(t *testing.T) {
	doc := Build(target(t, "http://media.example.com:8096"), sampleResults(), runStart, time.Second)

	var out strings.Builder
	if err := WriteQuiet(&out, doc, Options{}); err != nil {
		t.Fatalf("WriteQuiet: %v", err)
	}
	got := out.String()
	if lines := strings.Count(got, "\n"); lines != 1 {
		t.Fatalf("quiet mode printed %d lines:\n%s", lines, got)
	}
	if !strings.HasPrefix(got, "fail  NAT and CGNAT: This line") {
		t.Errorf("quiet line = %q", got)
	}
	if !strings.Contains(got, "carrier-grade NAT") {
		t.Errorf("the cause is missing: %q", got)
	}
	if strings.Contains(got, "MOST LIKELY CAUSE") || strings.Contains(got, "Local listener") {
		t.Errorf("the report leaked into quiet mode: %q", got)
	}
}

func TestWriteQuietFlattensAndSanitises(t *testing.T) {
	results := []checks.Result{{ID: "tls", Title: "TLS\033[2J certificate", Status: checks.StatusFail,
		Summary: "the certificate\nis for\tsomething else"}}
	doc := Build(target(t, "https://media.example.com"), results, runStart, time.Second)

	var out strings.Builder
	if err := WriteQuiet(&out, doc, Options{}); err != nil {
		t.Fatalf("WriteQuiet: %v", err)
	}
	got := strings.TrimSuffix(out.String(), "\n")
	if strings.ContainsAny(got, "\n\t\033") {
		t.Errorf("quiet mode has to stay one clean line: %q", got)
	}
	if !strings.Contains(got, "the certificate is for something else") {
		t.Errorf("quiet line = %q", got)
	}
}

func TestWriteQuietOnACleanRun(t *testing.T) {
	results := []checks.Result{{ID: "http", Title: "HTTP response", Status: checks.StatusPass, Summary: "answered 200 OK"}}
	doc := Build(target(t, "https://media.example.com"), results, runStart, time.Second)

	var out strings.Builder
	if err := WriteQuiet(&out, doc, Options{}); err != nil {
		t.Fatalf("WriteQuiet: %v", err)
	}
	if !strings.HasPrefix(out.String(), "pass  ") {
		t.Errorf("quiet line = %q", out.String())
	}
}

func TestWriteQuietColoursOnlyTheStatus(t *testing.T) {
	doc := Build(target(t, "http://media.example.com:8096"), sampleResults(), runStart, time.Second)

	var plain, coloured strings.Builder
	if err := WriteQuiet(&plain, doc, Options{}); err != nil {
		t.Fatalf("WriteQuiet: %v", err)
	}
	if err := WriteQuiet(&coloured, doc, Options{Color: true}); err != nil {
		t.Fatalf("WriteQuiet: %v", err)
	}
	if strings.Contains(plain.String(), "\033[") {
		t.Errorf("colour leaked into a plain quiet line: %q", plain.String())
	}
	if !strings.HasPrefix(coloured.String(), ansiRed+"fail"+ansiReset) {
		t.Errorf("coloured quiet line = %q", coloured.String())
	}
}

// "-" is a step that does not apply and "." is a step an earlier failure
// stopped: the README's legend says so, and the closing line used to add them
// together. A healthy run therefore ended with a count that reads as five
// steps cut short by a failure that never happened.
func TestSummaryLineCountsSkippedApartFromNotRun(t *testing.T) {
	tests := []struct {
		name    string
		summary Summary
		want    string
	}{
		{
			name:    "steps that simply do not apply",
			summary: Summary{Total: 18, Pass: 10, Warn: 3, Skip: 5},
			want:    "18 checks, 10 passed, 3 warning(s), 5 skipped  (exit 2)",
		},
		{
			name:    "a chain cut short at the first step",
			summary: Summary{Total: 18, Fail: 1, Blocked: 17},
			want:    "18 checks, 1 failed, 17 not run  (exit 1)",
		},
		{
			name:    "both at once",
			summary: Summary{Total: 18, Pass: 4, Fail: 1, Skip: 2, Blocked: 11},
			want:    "18 checks, 4 passed, 1 failed, 2 skipped, 11 not run  (exit 1)",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exit := ExitWarn
			if tc.summary.Fail > 0 {
				exit = ExitFail
			}
			if got := summaryLine(tc.summary, exit); got != tc.want {
				t.Errorf("summaryLine = %q, want %q", got, tc.want)
			}
		})
	}
}
