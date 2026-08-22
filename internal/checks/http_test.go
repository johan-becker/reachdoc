package checks

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func httpEnv(t *testing.T, target string, responses map[string]*http.Response) *Env {
	t.Helper()
	env := testEnv(t, target)
	env.HTTP = &fake.HTTPDoer{Responses: responses}
	return env
}

func TestHTTPSuccessPasses(t *testing.T) {
	env := httpEnv(t, "https://media.example.com", map[string]*http.Response{
		"https://media.example.com/": fake.Response(200, "hello", map[string]string{"Server": "nginx"}),
	})

	got := runHTTP(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "200 ok", "nginx")
	if got.Facts["status"] != 200 || got.Facts["redirect_count"] != 0 {
		t.Errorf("facts = %v", got.Facts)
	}
}

func TestHTTPFollowsAndReportsTheWholeRedirectChain(t *testing.T) {
	env := httpEnv(t, "http://media.example.com", map[string]*http.Response{
		"http://media.example.com/":      fake.Redirect(301, "https://media.example.com/"),
		"https://media.example.com/":     fake.Redirect(302, "/app/"),
		"https://media.example.com/app/": fake.Response(200, "ok", map[string]string{"Strict-Transport-Security": "max-age=63072000"}),
	})

	got := runHTTP(context.Background(), env)

	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "after 2 redirect(s)", "301", "302", "strict-transport-security")
	chain, ok := got.Facts["chain"].([]string)
	if !ok || len(chain) != 3 {
		t.Fatalf("chain fact = %v", got.Facts["chain"])
	}
	if got.Facts["final_url"] != "https://media.example.com/app/" {
		t.Errorf("final_url = %v", got.Facts["final_url"])
	}
	// The HSTS header is the reason a broken certificate cannot be worked
	// around with http://, so it has to be surfaced.
	if got.Facts["hsts"] != "max-age=63072000" {
		t.Errorf("hsts = %v", got.Facts["hsts"])
	}
}

func TestHTTPRedirectLoopBetweenSchemesFails(t *testing.T) {
	env := httpEnv(t, "http://media.example.com", map[string]*http.Response{
		"http://media.example.com/":  fake.Redirect(301, "https://media.example.com/"),
		"https://media.example.com/": fake.Redirect(302, "http://media.example.com/"),
	})

	got := runHTTP(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "loop", "err_too_many_redirects", "x-forwarded-proto", "terminates tls")
	if got.Facts["loop"] != "http-https" {
		t.Errorf("loop fact = %v", got.Facts["loop"])
	}
}

func TestHTTPSelfRedirectLoopFails(t *testing.T) {
	env := httpEnv(t, "https://media.example.com", map[string]*http.Response{
		"https://media.example.com/": fake.Redirect(302, "https://media.example.com/"),
	})

	got := runHTTP(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "loop")
	if got.Facts["loop"] != "same-url" {
		t.Errorf("loop fact = %v", got.Facts["loop"])
	}
}

func TestHTTPRedirectsToBrokenTLS(t *testing.T) {
	env := testEnv(t, "http://media.example.com")
	env.HTTP = &fake.HTTPDoer{
		Responses: map[string]*http.Response{
			"http://media.example.com/": fake.Redirect(301, "https://media.example.com/"),
		},
		Errors: map[string]error{
			"https://media.example.com/": errors.New(`x509: certificate has expired or is not yet valid`),
		},
	}

	got := runHTTP(context.Background(), env)

	wantStatus(t, got, StatusFail)
	// This is the loop that makes a site look completely dead.
	wantMentions(t, got, "redirects to https", "broken certificate", "turn the http-to-https redirect off")
}

func TestHTTPBadGatewayFails(t *testing.T) {
	env := httpEnv(t, "https://media.example.com", map[string]*http.Response{
		"https://media.example.com/": fake.Response(502, "", nil),
	})

	got := runHTTP(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "proxy is reachable but the service behind it is not", "127.0.0.1 inside that container")
}

func TestHTTPAuthenticationRequiredIsNotAReachabilityProblem(t *testing.T) {
	for _, status := range []int{401, 403} {
		env := httpEnv(t, "https://media.example.com", map[string]*http.Response{
			"https://media.example.com/": fake.Response(status, "", nil),
		})

		got := runHTTP(context.Background(), env)

		wantStatus(t, got, StatusWarn)
		wantMentions(t, got, "reachability is not the problem")
	}
}

func TestHTTPNotFoundWarns(t *testing.T) {
	env := httpEnv(t, "https://media.example.com/missing", map[string]*http.Response{
		"https://media.example.com/missing": fake.Response(404, "", nil),
	})

	got := runHTTP(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "404", "reverse proxy with no matching route")
}

func TestHTTPApplicationErrorWarns(t *testing.T) {
	env := httpEnv(t, "https://media.example.com", map[string]*http.Response{
		"https://media.example.com/": fake.Response(500, "", nil),
	})

	got := runHTTP(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "application problem rather than a reachability one")
}

func TestHTTPTooManyRedirectsFails(t *testing.T) {
	responses := map[string]*http.Response{}
	for i := 0; i <= maxRedirects+2; i++ {
		responses[redirectURL(i)] = fake.Redirect(302, redirectURL(i+1))
	}
	env := testEnv(t, "http://media.example.com/hop0")
	env.HTTP = &fake.HTTPDoer{Responses: responses}

	got := runHTTP(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "more than 10 times")
}

func redirectURL(i int) string {
	return fmt.Sprintf("http://media.example.com/hop%d", i)
}

func TestHTTPRequestFailureFails(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.HTTP = &fake.HTTPDoer{Errors: map[string]error{
		"http://media.example.com:8096/": errors.New("connection reset by peer"),
	}}

	got := runHTTP(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "curl -sv", "different protocol entirely")
}

func TestHTTPMalformedLocationFails(t *testing.T) {
	env := httpEnv(t, "http://media.example.com", map[string]*http.Response{
		"http://media.example.com/": fake.Redirect(302, "gopher://example.com/"),
	})

	got := runHTTP(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "not a usable url", "location header")
}

func TestHTTPSendsAnIdentifiableUserAgent(t *testing.T) {
	env := httpEnv(t, "https://media.example.com", map[string]*http.Response{
		"https://media.example.com/": fake.Response(200, "ok", nil),
	})

	runHTTP(context.Background(), env)

	doer := env.HTTP.(*fake.HTTPDoer)
	if len(doer.Requests) != 1 {
		t.Fatalf("requests = %v", doer.RequestURLs())
	}
	if got := doer.Requests[0].Header.Get("User-Agent"); got != netprobe.UserAgent {
		t.Errorf("User-Agent = %q, want %q", got, netprobe.UserAgent)
	}
}

func TestHTTPSkippedForTCPTargets(t *testing.T) {
	env := testEnv(t, "media.example.com:22")
	wantStatus(t, runHTTP(context.Background(), env), StatusSkip)
}

func TestHTTPWithoutClientWarns(t *testing.T) {
	env := testEnv(t, "https://media.example.com")
	wantStatus(t, runHTTP(context.Background(), env), StatusWarn)
}
