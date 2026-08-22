package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/johan-becker/reachdoc/internal/checks"
)

var runStart = time.Date(2026, 3, 14, 12, 0, 0, 0, time.UTC)

func target(t *testing.T, raw string) checks.Target {
	t.Helper()
	tgt, err := checks.ParseTarget(raw, 0)
	if err != nil {
		t.Fatalf("ParseTarget(%q): %v", raw, err)
	}
	return tgt
}

// sampleResults is a run where the listener is fine, the firewall could not be
// read, the NAT step failed, and everything after it was blocked.
func sampleResults() []checks.Result {
	return []checks.Result{
		{ID: "local_listener", Title: "Local listener", Status: checks.StatusPass, Summary: "Port 8096 is listening on all interfaces."},
		{ID: "local_firewall", Title: "Local firewall", Status: checks.StatusWarn, Summary: "The local firewall state could not be established.",
			Detail: []string{"nftables: the ruleset could not be read"},
			Fix:    []string{"Re-run with sudo for a definite answer."}},
		{ID: "nat", Title: "NAT and CGNAT", Status: checks.StatusFail, Summary: "This line is behind carrier-grade NAT, so no port forward can ever make it reachable over IPv4.",
			Detail: []string{"The router's WAN address 100.72.4.9 is inside 100.64.0.0/10."},
			Fix:    []string{"Ask the ISP for a public IPv4 address.", "Or reach the service over IPv6."}},
		{ID: "dns", Title: "DNS", Status: checks.StatusBlocked, Summary: "Not run: an earlier step already failed (NAT and CGNAT).", BlockedBy: "nat"},
		{ID: "tls", Title: "TLS certificate", Status: checks.StatusSkip, Summary: "The target is tcp, so there is no TLS to check."},
	}
}

func TestBuildCountsAndVerdict(t *testing.T) {
	doc := Build(target(t, "http://media.example.com:8096"), sampleResults(), runStart, 1234*time.Millisecond)

	if doc.Summary != (Summary{Total: 5, Pass: 1, Warn: 1, Fail: 1, Skip: 1, Blocked: 1}) {
		t.Errorf("summary = %+v", doc.Summary)
	}
	if doc.Summary.NotRun() != 2 {
		t.Errorf("NotRun() = %d", doc.Summary.NotRun())
	}
	// The first failure is the cause; the warning before it is not.
	if doc.Verdict.CheckID != "nat" || doc.Verdict.Status != checks.StatusFail {
		t.Errorf("verdict = %+v", doc.Verdict)
	}
	if len(doc.Verdict.Fix) != 2 {
		t.Errorf("the verdict must carry the failing check's fix: %+v", doc.Verdict)
	}
	if doc.ExitCode != ExitFail {
		t.Errorf("exit code = %d", doc.ExitCode)
	}
	if doc.DurationMS != 1234 || doc.StartedAt != "2026-03-14T12:00:00Z" {
		t.Errorf("timing = %d %q", doc.DurationMS, doc.StartedAt)
	}
}

func TestVerdictFallsBackToTheFirstWarning(t *testing.T) {
	results := []checks.Result{
		{ID: "a", Title: "A", Status: checks.StatusPass, Summary: "fine"},
		{ID: "b", Title: "B", Status: checks.StatusWarn, Summary: "odd", Fix: []string{"look at it"}},
		{ID: "c", Title: "C", Status: checks.StatusWarn, Summary: "also odd"},
	}
	doc := Build(target(t, "media.example.com:8096"), results, runStart, time.Second)

	if doc.Verdict.CheckID != "b" || doc.Verdict.Status != checks.StatusWarn {
		t.Errorf("verdict = %+v", doc.Verdict)
	}
	if doc.ExitCode != ExitWarn {
		t.Errorf("exit code = %d, want %d", doc.ExitCode, ExitWarn)
	}
}

func TestVerdictWhenEverythingPasses(t *testing.T) {
	results := []checks.Result{
		{ID: "a", Title: "A", Status: checks.StatusPass, Summary: "fine"},
		{ID: "b", Title: "B", Status: checks.StatusSkip, Summary: "not applicable"},
	}
	doc := Build(target(t, "media.example.com:8096"), results, runStart, time.Second)

	if doc.Verdict.Status != checks.StatusPass {
		t.Fatalf("verdict = %+v", doc.Verdict)
	}
	if !strings.Contains(doc.Verdict.Cause, "beyond this host's view") {
		t.Errorf("cause = %q", doc.Verdict.Cause)
	}
	if doc.ExitCode != ExitOK {
		t.Errorf("exit code = %d", doc.ExitCode)
	}
}

func TestVerdictWithNoResults(t *testing.T) {
	doc := Build(target(t, "media.example.com:8096"), nil, runStart, 0)
	if doc.Verdict.Status != checks.StatusWarn || doc.Verdict.Cause != "Nothing was checked." {
		t.Errorf("verdict = %+v", doc.Verdict)
	}
	if doc.Results == nil {
		t.Error("results must serialise as an empty array, not null")
	}
}

func TestWriteJSONSchema(t *testing.T) {
	doc := Build(target(t, "http://media.example.com:8096"), sampleResults(), runStart, time.Second)

	var out strings.Builder
	if err := WriteJSON(&out, doc); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if !strings.HasSuffix(out.String(), "\n") {
		t.Error("the JSON document must end with a newline")
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(out.String()), &parsed); err != nil {
		t.Fatalf("the output is not valid JSON: %v", err)
	}
	for _, key := range []string{"tool", "version", "schema_version", "started_at", "duration_ms", "target", "results", "verdict", "summary", "exit_code"} {
		if _, ok := parsed[key]; !ok {
			t.Errorf("the document has no %q field", key)
		}
	}
	if parsed["schema_version"].(float64) != SchemaVersion {
		t.Errorf("schema_version = %v", parsed["schema_version"])
	}
	if parsed["tool"] != "reachdoc" {
		t.Errorf("tool = %v", parsed["tool"])
	}

	results := parsed["results"].([]any)
	if len(results) != 5 {
		t.Fatalf("results = %d", len(results))
	}
	first := results[0].(map[string]any)
	for _, key := range []string{"id", "title", "status", "summary", "duration_ms"} {
		if _, ok := first[key]; !ok {
			t.Errorf("a result has no %q field: %v", key, first)
		}
	}
	// Optional fields must be omitted rather than emitted as null.
	if _, ok := first["fix"]; ok {
		t.Errorf("an empty fix must be omitted: %v", first)
	}

	blocked := results[3].(map[string]any)
	if blocked["blocked_by"] != "nat" {
		t.Errorf("blocked_by = %v", blocked["blocked_by"])
	}

	tgt := parsed["target"].(map[string]any)
	if tgt["host"] != "media.example.com" || tgt["port"].(float64) != 8096 || tgt["scheme"] != "http" {
		t.Errorf("target = %v", tgt)
	}
}

func TestExitCodeFor(t *testing.T) {
	tests := []struct {
		name    string
		results []checks.Result
		want    int
	}{
		{"empty", nil, ExitOK},
		{"all pass", []checks.Result{{Status: checks.StatusPass}}, ExitOK},
		{"skips only", []checks.Result{{Status: checks.StatusSkip}}, ExitOK},
		{"a warning", []checks.Result{{Status: checks.StatusPass}, {Status: checks.StatusWarn}}, ExitWarn},
		{"a failure outranks a warning", []checks.Result{{Status: checks.StatusWarn}, {Status: checks.StatusFail}}, ExitFail},
		{"blocked after a failure", []checks.Result{{Status: checks.StatusFail}, {Status: checks.StatusBlocked}}, ExitFail},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExitCodeFor(tc.results); got != tc.want {
				t.Errorf("ExitCodeFor = %d, want %d", got, tc.want)
			}
		})
	}
}

// An interrupted run proves nothing. Saying "everything reachdoc can check is
// working" and exiting 0 because the remaining checks were never run is the
// most misleading thing this package could do.
func TestInterruptedRunIsNotAPass(t *testing.T) {
	results := []checks.Result{
		{ID: "local_listener", Title: "Local listener", Status: checks.StatusPass, Summary: "listening"},
		{ID: "local_firewall", Title: "Local firewall", Status: checks.StatusBlocked,
			Summary: "Not run: the run was interrupted.", BlockedBy: checks.InterruptedBy},
	}

	doc := Build(target(t, "https://media.example.com"), results, runStart, time.Second)

	if doc.ExitCode != ExitWarn {
		t.Errorf("exit code = %d, want %d", doc.ExitCode, ExitWarn)
	}
	if doc.Verdict.Status != checks.StatusWarn {
		t.Errorf("verdict status = %q, want warn", doc.Verdict.Status)
	}
	if !strings.Contains(doc.Verdict.Cause, "interrupted") {
		t.Errorf("verdict cause = %q, want it to say the run was interrupted", doc.Verdict.Cause)
	}
}

// A passing service preset carries its advice in Fix, and the verdict is where
// that advice belongs: everything reachable, and the service still refusing
// the request.
func TestVerdictCarriesThePresetAdviceWhenNothingIsBroken(t *testing.T) {
	results := []checks.Result{
		{ID: "service", Title: "Service preset", Status: checks.StatusPass,
			Summary: "Diagnosing nextcloud on port 443.",
			Fix:     []string{"occ config:system:set trusted_domains 1 --value=cloud.example.com"}},
		{ID: "http", Title: "HTTP response", Status: checks.StatusPass, Summary: "answered 200 OK"},
	}
	doc := Build(target(t, "https://cloud.example.com"), results, runStart, time.Second)

	if doc.Verdict.Status != checks.StatusPass {
		t.Fatalf("verdict = %q, want pass", doc.Verdict.Status)
	}
	if len(doc.Verdict.Fix) != 1 || !strings.Contains(doc.Verdict.Fix[0], "trusted_domains") {
		t.Errorf("verdict fix = %v, want the preset's advice", doc.Verdict.Fix)
	}
	if !strings.Contains(doc.Verdict.Cause, "the service's own configuration") {
		t.Errorf("verdict cause = %q", doc.Verdict.Cause)
	}
}

// A preset that warned has its own line in the report already; the verdict
// names the warning rather than repeating the advice under a clean bill.
func TestVerdictDoesNotBorrowAdviceFromAWarningPreset(t *testing.T) {
	results := []checks.Result{
		{ID: "service", Title: "Service preset", Status: checks.StatusWarn,
			Summary: "nextcloud is being diagnosed on port 9096.",
			Fix:     []string{"occ config:system:set trusted_domains 1 --value=cloud.example.com"}},
	}
	doc := Build(target(t, "https://cloud.example.com"), results, runStart, time.Second)

	if doc.Verdict.Status != checks.StatusWarn {
		t.Fatalf("verdict = %q, want warn", doc.Verdict.Status)
	}
	if !strings.Contains(doc.Verdict.Cause, "port 9096") {
		t.Errorf("verdict cause = %q, want the warning itself", doc.Verdict.Cause)
	}
}

func TestVerdictWithoutAPresetSaysNothingAboutOne(t *testing.T) {
	results := []checks.Result{{ID: "http", Title: "HTTP response", Status: checks.StatusPass, Summary: "answered 200 OK"}}
	doc := Build(target(t, "https://cloud.example.com"), results, runStart, time.Second)

	if len(doc.Verdict.Fix) != 0 {
		t.Errorf("verdict fix = %v, want none", doc.Verdict.Fix)
	}
	if strings.Contains(doc.Verdict.Cause, "own configuration") {
		t.Errorf("verdict cause = %q", doc.Verdict.Cause)
	}
}

// The preset is step 0 and not a network check at all. Taken in chain order
// its warning outranked every network warning below it, so a run in which the
// firewall was unreadable, no port-mapping protocol answered and the router
// did not hairpin was summed up as "you are diagnosing a port that is not the
// default", with the preset's service advice as what to do about it.
func TestANetworkWarningOutranksThePresetsOpinion(t *testing.T) {
	results := []checks.Result{
		{ID: "service", Title: "Service preset", Status: checks.StatusWarn,
			Summary: "jellyfin is being diagnosed on port 9096, which is not one of its defaults (8096 and 8920).",
			Fix:     []string{"Docker: the container port has to be published, -p 8096:8096"}},
		{ID: "local_firewall", Title: "Local firewall", Status: checks.StatusWarn,
			Summary: "The local firewall state could not be established.",
			Fix:     []string{"Re-run with sudo for a definite answer."}},
		{ID: "hairpin_nat", Title: "Hairpin NAT", Status: checks.StatusWarn, Summary: "The router does not hairpin."},
	}
	doc := Build(target(t, "media.example.com:9096"), results, runStart, time.Second)

	if doc.Verdict.CheckID != "local_firewall" {
		t.Errorf("verdict = %+v, want the first network warning rather than the preset's", doc.Verdict)
	}
	for _, fix := range doc.Verdict.Fix {
		if strings.Contains(fix, "8096:8096") {
			t.Errorf("the verdict carries the preset's advice about another port: %q", fix)
		}
	}
}

// With nothing on the network to report, the preset's warning is the finding,
// and it has to stay one.
func TestThePresetWarningStandsWhenNothingElseWarns(t *testing.T) {
	results := []checks.Result{
		{ID: "service", Title: "Service preset", Status: checks.StatusWarn,
			Summary: "jellyfin is being diagnosed on port 9096, which is not one of its defaults (8096 and 8920).",
			Fix:     []string{"Check the port the service is really configured for."}},
		{ID: "local_firewall", Title: "Local firewall", Status: checks.StatusPass, Summary: "The local firewall allows it."},
	}
	doc := Build(target(t, "media.example.com:9096"), results, runStart, time.Second)

	if doc.Verdict.CheckID != "service" || doc.Verdict.Status != checks.StatusWarn {
		t.Errorf("verdict = %+v, want the preset's warning", doc.Verdict)
	}
	if len(doc.Verdict.Fix) != 1 {
		t.Errorf("verdict fix = %v, want the preset's own advice", doc.Verdict.Fix)
	}
}

// A failure anywhere still wins outright: the chain is ordered by causality.
func TestAFailureStillOutranksAPresetWarning(t *testing.T) {
	results := []checks.Result{
		{ID: "service", Title: "Service preset", Status: checks.StatusWarn, Summary: "diagnosed on an unusual port"},
		{ID: "nat", Title: "NAT and CGNAT", Status: checks.StatusFail, Summary: "carrier-grade NAT"},
	}
	doc := Build(target(t, "media.example.com:9096"), results, runStart, time.Second)

	if doc.Verdict.CheckID != "nat" || doc.Verdict.Status != checks.StatusFail {
		t.Errorf("verdict = %+v, want the failure", doc.Verdict)
	}
}
