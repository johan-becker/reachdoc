// Package report turns a finished diagnostic run into something a person or a
// program can read: an ordered human report ending in a single verdict, or a
// JSON document with a stable schema.
package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/johan-becker/reachdoc/internal/checks"
	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// SchemaVersion identifies the shape of the JSON document. It is incremented
// only when a field is removed or changes meaning; adding a field does not
// change it, so consumers can rely on what they already read.
const SchemaVersion = 1

// Exit codes. They are part of the interface: scripts depend on them.
const (
	// ExitOK means nothing is wrong.
	ExitOK = 0
	// ExitFail means at least one check failed.
	ExitFail = 1
	// ExitWarn means nothing failed but something needs attention.
	ExitWarn = 2
	// ExitUsage means reachdoc was invoked wrongly and nothing ran.
	ExitUsage = 3
)

// Document is the --json output.
type Document struct {
	Tool          string          `json:"tool"`
	Version       string          `json:"version"`
	SchemaVersion int             `json:"schema_version"`
	StartedAt     string          `json:"started_at"`
	DurationMS    int64           `json:"duration_ms"`
	Target        checks.Target   `json:"target"`
	Results       []checks.Result `json:"results"`
	Verdict       Verdict         `json:"verdict"`
	Summary       Summary         `json:"summary"`
	ExitCode      int             `json:"exit_code"`
}

// Verdict is the single answer: what is most likely broken, and what to do.
type Verdict struct {
	Status  checks.Status `json:"status"`
	CheckID string        `json:"check_id,omitempty"`
	Title   string        `json:"title,omitempty"`
	Cause   string        `json:"cause"`
	Fix     []string      `json:"fix,omitempty"`
}

// Summary counts the outcomes.
type Summary struct {
	Total   int `json:"total"`
	Pass    int `json:"pass"`
	Warn    int `json:"warn"`
	Fail    int `json:"fail"`
	Skip    int `json:"skip"`
	Blocked int `json:"blocked"`
}

// NotRun is how many checks did not produce a finding, either because they do
// not apply or because an earlier failure stopped the chain.
func (s Summary) NotRun() int { return s.Skip + s.Blocked }

// Build assembles a document from a finished run.
func Build(target checks.Target, results []checks.Result, startedAt time.Time, duration time.Duration) Document {
	doc := Document{
		Tool:          "reachdoc",
		Version:       netprobe.Version,
		SchemaVersion: SchemaVersion,
		StartedAt:     startedAt.UTC().Format(time.RFC3339),
		DurationMS:    duration.Milliseconds(),
		Target:        target,
		Results:       results,
		Summary:       summarise(results),
	}
	doc.Verdict = verdictFor(results)
	doc.ExitCode = ExitCodeFor(results)
	if doc.Results == nil {
		doc.Results = []checks.Result{}
	}
	return doc
}

func summarise(results []checks.Result) Summary {
	s := Summary{Total: len(results)}
	for _, r := range results {
		switch r.Status {
		case checks.StatusPass:
			s.Pass++
		case checks.StatusWarn:
			s.Warn++
		case checks.StatusFail:
			s.Fail++
		case checks.StatusSkip:
			s.Skip++
		case checks.StatusBlocked:
			s.Blocked++
		}
	}
	return s
}

// verdictFor names the first real breakage. The chain is ordered by causality,
// so the first failure is the cause and every later one is a consequence.
func verdictFor(results []checks.Result) Verdict {
	for _, r := range results {
		if r.Status == checks.StatusFail {
			return Verdict{Status: checks.StatusFail, CheckID: r.ID, Title: r.Title, Cause: r.Summary, Fix: r.Fix}
		}
	}
	// A warning from the service preset is an opinion about a port number, not
	// a network finding, and it is the first entry in the chain. Taken in
	// chain order it therefore outranked every network warning below it and
	// became the MOST LIKELY CAUSE of a run in which the firewall was
	// unreadable, no port-mapping protocol answered and the router did not
	// hairpin -- carrying the preset's canned service advice as "What to do",
	// and burying all three. The preset stands as the verdict only when
	// nothing on the network warned, which is what the README promises.
	var preset *checks.Result
	for i, r := range results {
		if r.Status != checks.StatusWarn {
			continue
		}
		if r.ID == presetCheckID {
			if preset == nil {
				preset = &results[i]
			}
			continue
		}
		return Verdict{Status: checks.StatusWarn, CheckID: r.ID, Title: r.Title, Cause: r.Summary, Fix: r.Fix}
	}
	if preset != nil {
		return Verdict{Status: checks.StatusWarn, CheckID: preset.ID, Title: preset.Title, Cause: preset.Summary, Fix: preset.Fix}
	}
	if len(results) == 0 {
		return Verdict{Status: checks.StatusWarn, Cause: "Nothing was checked."}
	}
	if checks.Interrupted(results) {
		return Verdict{
			Status: checks.StatusWarn,
			Cause:  "The run was interrupted, so this report covers only the steps that finished. Nothing below them was checked.",
			Fix:    []string{"Run reachdoc again and let it finish for a complete answer."},
		}
	}
	verdict := Verdict{
		Status: checks.StatusPass,
		Cause:  "Everything reachdoc can check from here is working. If the service is still unreachable, the problem is beyond this host's view: an ISP filtering the port, or something at the client's end.",
	}
	if advice := presetAdvice(results); len(advice) > 0 {
		// Every packet arrives and the service still refuses the request. That
		// is where a preset earns its place, and it is the only point in the
		// report where the service's own configuration is the last suspect
		// standing.
		verdict.Cause += " The next suspect is the service's own configuration, and these are the settings that produce exactly this symptom."
		verdict.Fix = advice
	}
	return verdict
}

// presetCheckID is the id of the service preset step. It is step 0 and not a
// network check at all, which is why the verdict treats it apart from the
// rest of the chain.
const presetCheckID = "service"

// presetAdvice returns the service preset's remediation, which a passing
// preset check carries precisely so that the verdict can pick it up here.
func presetAdvice(results []checks.Result) []string {
	for _, r := range results {
		if r.ID == presetCheckID && r.Status == checks.StatusPass {
			return r.Fix
		}
	}
	return nil
}

// ExitCodeFor maps a run onto a process exit status.
func ExitCodeFor(results []checks.Result) int {
	switch checks.Worst(results) {
	case checks.StatusFail:
		return ExitFail
	case checks.StatusWarn:
		return ExitWarn
	}
	if checks.Interrupted(results) {
		// An interrupted run proves nothing, so it must not exit 0.
		return ExitWarn
	}
	return ExitOK
}

// WriteJSON writes the document as indented JSON with a trailing newline.
func WriteJSON(w io.Writer, doc Document) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
