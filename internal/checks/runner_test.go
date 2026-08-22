package checks

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func recordingCheck(id string, status Status, ran *[]string) Check {
	return New(id, "Title of "+id, func(context.Context, *Env) Result {
		*ran = append(*ran, id)
		return Result{Status: status, Summary: id + " summary"}
	})
}

func TestRunShortCircuitsAfterFirstFailure(t *testing.T) {
	var ran []string
	chain := []Check{
		recordingCheck("one", StatusPass, &ran),
		recordingCheck("two", StatusWarn, &ran),
		recordingCheck("three", StatusFail, &ran),
		recordingCheck("four", StatusPass, &ran),
		recordingCheck("five", StatusFail, &ran),
	}

	env := &Env{State: NewState()}
	results := Run(context.Background(), env, chain)

	if len(results) != len(chain) {
		t.Fatalf("got %d results, want %d: every check must appear in the report", len(results), len(chain))
	}
	wantRan := []string{"one", "two", "three"}
	if len(ran) != len(wantRan) {
		t.Fatalf("checks actually run = %v, want %v", ran, wantRan)
	}
	for i, id := range wantRan {
		if ran[i] != id {
			t.Fatalf("checks actually run = %v, want %v", ran, wantRan)
		}
	}

	for _, r := range results[3:] {
		if r.Status != StatusBlocked {
			t.Errorf("%s: status = %q, want %q", r.ID, r.Status, StatusBlocked)
		}
		if r.BlockedBy != "three" {
			t.Errorf("%s: blocked_by = %q, want %q", r.ID, r.BlockedBy, "three")
		}
		if r.Summary == "" {
			t.Errorf("%s: blocked result has no summary", r.ID)
		}
	}
	if results[3].Title != "Title of four" {
		t.Errorf("blocked result title = %q, want the check's own title", results[3].Title)
	}
}

func TestRunContinueOnFailRunsEverything(t *testing.T) {
	var ran []string
	chain := []Check{
		recordingCheck("one", StatusFail, &ran),
		recordingCheck("two", StatusPass, &ran),
		recordingCheck("three", StatusFail, &ran),
	}

	env := &Env{State: NewState(), ContinueOnFail: true}
	results := Run(context.Background(), env, chain)

	if len(ran) != 3 {
		t.Fatalf("checks run = %v, want all three", ran)
	}
	for _, r := range results {
		if r.Status == StatusBlocked {
			t.Errorf("%s was blocked even though ContinueOnFail is set", r.ID)
		}
	}
}

func TestRunFillsIdentityAndDuration(t *testing.T) {
	clock := fake.Clock(time.Unix(1700000000, 0), 40*time.Millisecond)
	env := &Env{State: NewState(), Now: clock}
	results := Run(context.Background(), env, []Check{
		New("solo", "A solo check", func(context.Context, *Env) Result { return pass("fine") }),
	})
	if results[0].ID != "solo" || results[0].Title != "A solo check" {
		t.Fatalf("identity not filled in: %+v", results[0])
	}
	if results[0].DurationMS != 40 {
		t.Fatalf("duration = %dms, want 40ms from the fake clock", results[0].DurationMS)
	}
}

func TestRunRecoversFromPanic(t *testing.T) {
	var ran []string
	chain := []Check{
		New("boom", "Exploding check", func(context.Context, *Env) Result {
			panic(errors.New("kaboom"))
		}),
		recordingCheck("after", StatusPass, &ran),
	}
	results := Run(context.Background(), &Env{State: NewState()}, chain)

	if results[0].Status != StatusFail {
		t.Fatalf("panicking check status = %q, want %q", results[0].Status, StatusFail)
	}
	if results[0].Err == "" {
		t.Error("panicking check has no error text")
	}
	if len(ran) != 0 {
		t.Error("a panic should still short-circuit the chain")
	}
	if results[1].Status != StatusBlocked {
		t.Errorf("check after the panic: status = %q, want %q", results[1].Status, StatusBlocked)
	}
}

func TestRunGivesEachCheckADeadline(t *testing.T) {
	env := &Env{State: NewState(), Timeout: 20 * time.Millisecond}
	var deadlineSet bool
	Run(context.Background(), env, []Check{
		New("deadline", "Deadline check", func(ctx context.Context, _ *Env) Result {
			_, deadlineSet = ctx.Deadline()
			return pass("ok")
		}),
	})
	if !deadlineSet {
		t.Fatal("checks must be given a bounded context")
	}
}

func TestRunCreatesStateWhenMissing(t *testing.T) {
	env := &Env{}
	Run(context.Background(), env, []Check{
		New("stateful", "Stateful check", func(_ context.Context, e *Env) Result {
			if e.State == nil {
				t.Error("State must never be nil inside a check")
			}
			return pass("ok")
		}),
	})
	if env.State == nil {
		t.Fatal("Run must populate Env.State")
	}
}

func TestWorst(t *testing.T) {
	tests := []struct {
		name     string
		statuses []Status
		want     Status
	}{
		{"all pass", []Status{StatusPass, StatusPass}, StatusPass},
		{"warn beats pass", []Status{StatusPass, StatusWarn, StatusPass}, StatusWarn},
		{"fail beats warn", []Status{StatusWarn, StatusFail, StatusPass}, StatusFail},
		{"blocked beats pass", []Status{StatusPass, StatusBlocked}, StatusBlocked},
		{"warn beats blocked", []Status{StatusBlocked, StatusWarn}, StatusWarn},
		{"skip is not a problem", []Status{StatusPass, StatusSkip}, StatusPass},
		{"empty", nil, StatusPass},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			results := make([]Result, 0, len(tc.statuses))
			for _, s := range tc.statuses {
				results = append(results, Result{Status: s})
			}
			if got := Worst(results); got != tc.want {
				t.Fatalf("Worst(%v) = %q, want %q", tc.statuses, got, tc.want)
			}
		})
	}
}

func TestPublicAddrsIsDiscoveredOnce(t *testing.T) {
	disco := &fake.PublicIP{V4: fake.Public("203.0.113.7", "https://example.invalid/ip")}
	env := &Env{State: NewState(), PublicIP: disco, Timeout: time.Second}

	for i := 0; i < 3; i++ {
		v4, _, err4, _ := env.PublicAddrs(context.Background())
		if err4 != nil {
			t.Fatalf("unexpected error: %v", err4)
		}
		if v4.Addr.String() != "203.0.113.7" {
			t.Fatalf("v4 = %s, want 203.0.113.7", v4.Addr)
		}
	}
	if disco.Calls4 != 1 || disco.Calls6 != 1 {
		t.Fatalf("discoverer called %d/%d times, want exactly once per family", disco.Calls4, disco.Calls6)
	}
}

func TestPublicAddrsWithoutDiscoverer(t *testing.T) {
	env := &Env{State: NewState()}
	_, _, err4, err6 := env.PublicAddrs(context.Background())
	if err4 == nil || err6 == nil {
		t.Fatal("missing discoverer must surface as an error, not a zero address")
	}
}

func TestResultBuilders(t *testing.T) {
	r := fail("broken").
		withDetail("one", "", "two").
		withFix("do this").
		withFact("port", 8096).
		withErr(errors.New("underlying"))

	if r.Status != StatusFail || r.Summary != "broken" {
		t.Fatalf("unexpected result: %+v", r)
	}
	if len(r.Detail) != 2 {
		t.Fatalf("detail = %v, want empty lines dropped", r.Detail)
	}
	if len(r.Fix) != 1 || r.Facts["port"] != 8096 || r.Err != "underlying" {
		t.Fatalf("unexpected result: %+v", r)
	}
	if got := warn("w").Status; got != StatusWarn {
		t.Errorf("warn() = %q", got)
	}
	if got := skip("s").Status; got != StatusSkip {
		t.Errorf("skip() = %q", got)
	}
	if got := pass("p").Status; got != StatusPass {
		t.Errorf("pass() = %q", got)
	}
	if r.withErr(nil).Err != "underlying" {
		t.Error("withErr(nil) must not clear an existing error")
	}
}

// Ctrl-C cancels the context. Running the rest of the chain against a dead
// context does not produce "not run", it produces a confident failure for
// every network-facing check, because a cancelled dial is indistinguishable
// from a dropped packet and a dropped packet is diagnosed as a firewall.
func TestRunStopsWhenTheContextIsCancelled(t *testing.T) {
	var ran []string
	ctx, cancel := context.WithCancel(context.Background())
	chain := []Check{
		New("one", "One", func(context.Context, *Env) Result {
			ran = append(ran, "one")
			cancel() // the interrupt arrives while the first check is running
			return Result{Status: StatusPass, Summary: "fine"}
		}),
		recordingCheck("two", StatusFail, &ran),
		recordingCheck("three", StatusFail, &ran),
	}

	results := Run(ctx, &Env{State: NewState()}, chain)

	if len(ran) != 1 {
		t.Fatalf("checks actually run = %v, want only the first", ran)
	}
	if len(results) != len(chain) {
		t.Fatalf("got %d results, want one per check", len(results))
	}
	for _, r := range results[1:] {
		if r.Status != StatusBlocked {
			t.Errorf("%s: status = %q, want %q", r.ID, r.Status, StatusBlocked)
		}
		if r.BlockedBy != InterruptedBy {
			t.Errorf("%s: blocked_by = %q, want %q", r.ID, r.BlockedBy, InterruptedBy)
		}
		if !strings.Contains(r.Summary, "interrupted") {
			t.Errorf("%s: summary = %q, want it to say the run was interrupted", r.ID, r.Summary)
		}
	}
	if !Interrupted(results) {
		t.Error("Interrupted() = false, want true")
	}
}

func TestInterruptedIsNotAnOrdinaryBlock(t *testing.T) {
	var ran []string
	chain := []Check{
		recordingCheck("one", StatusFail, &ran),
		recordingCheck("two", StatusPass, &ran),
	}
	if Interrupted(Run(context.Background(), &Env{State: NewState()}, chain)) {
		t.Error("a chain stopped by a failing check must not report as interrupted")
	}
}
