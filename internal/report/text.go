package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/johan-becker/reachdoc/internal/checks"
)

// Glyphs for each outcome. They are deliberately one column wide so that the
// summary column lines up whatever the terminal does with wide characters.
const (
	glyphPass    = "+"
	glyphWarn    = "!"
	glyphFail    = "x"
	glyphSkip    = "-"
	glyphBlocked = "."
)

// ANSI colours, used only when the output is going to a terminal.
const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiRed    = "\033[31m"
	ansiGrey   = "\033[90m"
)

// Options controls how the human report is rendered.
type Options struct {
	// Color turns ANSI colouring on.
	Color bool
	// Verbose prints the supporting detail of passing checks too. Failing and
	// warning checks always show their detail.
	Verbose bool
	// Width is the column at which text is wrapped. Zero means 96.
	Width int
}

const (
	defaultWidth = 96
	titleColumn  = 28
	indent       = "        "
)

// WriteText renders the ordered report and the final verdict.
func WriteText(w io.Writer, doc Document, opts Options) error {
	width := opts.Width
	if width <= 0 {
		width = defaultWidth
	}
	b := &strings.Builder{}
	p := printer{b: b, color: opts.Color, width: width}

	p.line(p.paint(ansiBold, "reachdoc "+clean(doc.Version)) + p.paint(ansiGrey, "  https://github.com/johan-becker/reachdoc"))
	p.line("Diagnosing " + p.paint(ansiBold, clean(doc.Target.String())))
	p.line("")

	for _, res := range doc.Results {
		p.result(res, opts.Verbose)
	}

	p.line("")
	p.verdict(doc.Verdict)
	p.line("")
	p.line(p.paint(ansiGrey, summaryLine(doc.Summary, doc.ExitCode)))

	_, err := io.WriteString(w, b.String())
	return err
}

type printer struct {
	b     *strings.Builder
	color bool
	width int
}

func (p *printer) line(s string) {
	p.b.WriteString(s)
	p.b.WriteByte('\n')
}

func (p *printer) paint(code, s string) string {
	if !p.color || s == "" {
		return s
	}
	return code + s + ansiReset
}

// result prints one check: a glyph, the title in a fixed column, the summary,
// then its supporting detail and its remediation.
func (p *printer) result(res checks.Result, verbose bool) {
	glyph, color := glyphFor(res.Status)
	title := clean(res.Title)
	if title == "" {
		title = clean(res.ID)
	}
	padded := title
	if len(padded) < titleColumn {
		padded += strings.Repeat(" ", titleColumn-len(padded))
	}

	head := fmt.Sprintf(" %s  %s", p.paint(color, glyph), p.paint(ansiBold, padded))
	summary := wrap(res.Summary, p.width-titleColumn-4)
	for i, chunk := range summary {
		if i == 0 {
			p.line(head + chunk)
			continue
		}
		p.line(strings.Repeat(" ", titleColumn+4) + chunk)
	}
	if len(summary) == 0 {
		p.line(head)
	}

	showDetail := verbose || res.Status == checks.StatusFail || res.Status == checks.StatusWarn
	if showDetail {
		for _, d := range res.Detail {
			p.wrapped(indent, d, ansiGrey)
		}
		if res.Err != "" {
			p.wrapped(indent, "error: "+res.Err, ansiGrey)
		}
	}
	if len(res.Fix) > 0 && res.Status != checks.StatusPass {
		p.line(indent + p.paint(ansiBold, "fix"))
		p.numbered(indent+"  ", res.Fix)
	}
}

// numbered prints a list where wrapped lines hang under the text rather than
// under the number, so a long command stays visually one item.
func (p *printer) numbered(prefix string, items []string) {
	for i, item := range items {
		label := fmt.Sprintf("%d. ", i+1)
		hang := strings.Repeat(" ", len(label))
		for j, chunk := range wrap(item, p.width-len(prefix)-len(label)) {
			if j == 0 {
				p.line(prefix + label + chunk)
				continue
			}
			p.line(prefix + hang + chunk)
		}
	}
}

func (p *printer) wrapped(prefix, text, color string) {
	for _, chunk := range wrap(text, p.width-len(prefix)) {
		p.line(prefix + p.paint(color, chunk))
	}
}

func (p *printer) verdict(v Verdict) {
	rule := strings.Repeat("-", p.width)
	p.line(p.paint(ansiGrey, rule))

	_, color := glyphFor(v.Status)
	heading := "MOST LIKELY CAUSE"
	if v.Status == checks.StatusPass {
		heading = "NOTHING BROKEN HERE"
	}
	p.line(p.paint(ansiBold+color, heading))
	if v.Title != "" {
		p.line("  " + p.paint(ansiBold, clean(v.Title)))
	}
	for _, chunk := range wrap(v.Cause, p.width-2) {
		p.line("  " + chunk)
	}
	if len(v.Fix) > 0 {
		p.line("")
		p.line("  " + p.paint(ansiBold, "What to do"))
		p.numbered("    ", v.Fix)
	}
}

func glyphFor(status checks.Status) (glyph, color string) {
	switch status {
	case checks.StatusPass:
		return glyphPass, ansiGreen
	case checks.StatusWarn:
		return glyphWarn, ansiYellow
	case checks.StatusFail:
		return glyphFail, ansiRed
	case checks.StatusSkip:
		return glyphSkip, ansiGrey
	default:
		return glyphBlocked, ansiGrey
	}
}

func summaryLine(s Summary, exitCode int) string {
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
	if s.NotRun() > 0 {
		parts = append(parts, fmt.Sprintf("%d not run", s.NotRun()))
	}
	return strings.Join(parts, ", ") + fmt.Sprintf("  (exit %d)", exitCode)
}

// clean removes terminal control characters from text that came from somewhere
// else.
//
// Much of what this report prints is remote-controlled: certificate subjects
// and SANs, DNS names decoded from wire labels, an external prober's answer.
// A hostile server can put ANSI escapes in any of them, and a report that
// writes them through can be made to clear the screen and paint its own green
// verdict above the real one. Tab and newline survive; everything else in C0,
// DEL and C1 becomes U+FFFD, and reachdoc's own colouring is applied
// afterwards.
func clean(s string) string {
	if strings.IndexFunc(s, isControlRune) < 0 {
		return s
	}
	return strings.Map(func(r rune) rune {
		if isControlRune(r) {
			return '\uFFFD'
		}
		return r
	}, s)
}

func isControlRune(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f:
		return true
	default:
		return false
	}
}

// wrap breaks text into lines no longer than width, on spaces where it can.
// A word longer than the width is left alone rather than cut, because the long
// words here are commands and URLs that must stay copy-pasteable.
//
// Everything a check reports reaches the terminal through here, which is why
// this is where control characters are removed.
func wrap(text string, width int) []string {
	text = clean(strings.TrimSpace(text))
	if text == "" {
		return nil
	}
	if width < 20 {
		width = 20
	}
	var lines []string
	for _, paragraph := range strings.Split(text, "\n") {
		words := strings.Fields(paragraph)
		if len(words) == 0 {
			lines = append(lines, "")
			continue
		}
		current := words[0]
		for _, word := range words[1:] {
			if len(current)+1+len(word) > width {
				lines = append(lines, current)
				current = word
				continue
			}
			current += " " + word
		}
		lines = append(lines, current)
	}
	return lines
}

// WriteExplanation renders the long form of one check: what it establishes,
// why the failure it looks for is hard to see, and what a pass does not prove.
//
// The paragraphs are re-flowed to the requested width rather than printed as
// they are stored, so that --explain reads the same in an 80-column terminal
// as in a wide one.
func WriteExplanation(w io.Writer, e checks.Explanation, opts Options) error {
	width := opts.Width
	if width <= 0 {
		width = defaultWidth
	}
	b := &strings.Builder{}
	p := printer{b: b, color: opts.Color, width: width}

	p.line(p.paint(ansiBold, clean(e.Title)) + p.paint(ansiGrey, "  ("+clean(e.ID)+")"))
	p.line(p.paint(ansiGrey, strings.Repeat("-", width)))
	for _, paragraph := range strings.Split(e.Text, "\n\n") {
		p.line("")
		for _, chunk := range wrap(strings.Join(strings.Fields(paragraph), " "), width) {
			p.line(chunk)
		}
	}

	_, err := io.WriteString(w, b.String())
	return err
}
