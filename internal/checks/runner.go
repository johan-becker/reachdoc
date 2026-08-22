package checks

import (
	"context"
	"fmt"
	"time"
)

// InterruptedBy is the BlockedBy value on checks that were not run because the
// run itself was stopped, as opposed to being blocked by an earlier failure.
const InterruptedBy = "interrupted"

// Interrupted reports whether a run was stopped before it finished.
func Interrupted(results []Result) bool {
	for _, r := range results {
		if r.Status == StatusBlocked && r.BlockedBy == InterruptedBy {
			return true
		}
	}
	return false
}

// Run executes the chain in order.
//
// The first check that fails short-circuits the rest: every later check is
// recorded as blocked by it instead of being run. That is deliberate. Once the
// service is bound to loopback only, or the ISP has put the line behind
// carrier-grade NAT, every later check would fail too, and a screen full of
// cascading failures hides the one that matters.
//
// Setting Env.ContinueOnFail runs the whole chain anyway, which is useful when
// you want the complete picture rather than the first cause.
func Run(ctx context.Context, env *Env, chain []Check) []Result {
	if env.State == nil {
		env.State = NewState()
	}
	results := make([]Result, 0, len(chain))
	var blocker *Result

	for _, c := range chain {
		if err := ctx.Err(); err != nil {
			// Ctrl-C. Running the rest against a dead context would not
			// produce "not run", it would produce a confident failure for
			// every network-facing check: a cancelled dial looks exactly like
			// a dropped packet, and a dropped packet is diagnosed as a
			// firewall. Say the run was interrupted instead.
			results = append(results, Result{
				ID:        c.ID(),
				Title:     c.Title(),
				Status:    StatusBlocked,
				Summary:   "Not run: the run was interrupted.",
				BlockedBy: InterruptedBy,
			})
			continue
		}
		if blocker != nil && !env.ContinueOnFail {
			results = append(results, Result{
				ID:        c.ID(),
				Title:     c.Title(),
				Status:    StatusBlocked,
				Summary:   fmt.Sprintf("Not run: an earlier step already failed (%s).", blocker.Title),
				BlockedBy: blocker.ID,
			})
			continue
		}

		start := env.now()
		res := runOne(ctx, c, env)
		res.ID = c.ID()
		res.Title = c.Title()
		res.DurationMS = env.now().Sub(start).Milliseconds()
		results = append(results, res)

		if res.Status == StatusFail && blocker == nil {
			b := res
			blocker = &b
		}
	}
	return results
}

// runOne runs a single check with its own timeout budget and turns a panic into
// a failed result, so that one broken check cannot take down the whole report.
func runOne(ctx context.Context, c Check, env *Env) (res Result) {
	defer func() {
		if r := recover(); r != nil {
			res = Result{
				Status:  StatusFail,
				Summary: "This check crashed; that is a bug in reachdoc, not a problem with your host.",
				Err:     fmt.Sprintf("panic: %v", r),
				Fix:     []string{"Please report this at https://github.com/johan-becker/reachdoc/issues, including the command you ran."},
			}
		}
	}()

	// Each check gets its own budget: a slow DNS server should not eat the
	// time the TLS handshake needs.
	budget := env.timeout() * 2
	if budget <= 0 {
		budget = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	return c.Run(cctx, env)
}

// Worst returns the most severe status in a set of results.
func Worst(results []Result) Status {
	worst := StatusPass
	for _, r := range results {
		if r.Status.Severity() > worst.Severity() {
			worst = r.Status
		}
	}
	return worst
}

// funcCheck adapts a function into a Check. It keeps the individual check files
// short: each one declares its identity once and the body stays a function.
type funcCheck struct {
	id    string
	title string
	run   func(ctx context.Context, env *Env) Result
}

func (f funcCheck) ID() string    { return f.id }
func (f funcCheck) Title() string { return f.title }
func (f funcCheck) Run(ctx context.Context, env *Env) Result {
	return f.run(ctx, env)
}

// New builds a Check from an id, a title and a function.
func New(id, title string, run func(ctx context.Context, env *Env) Result) Check {
	return funcCheck{id: id, title: title, run: run}
}
