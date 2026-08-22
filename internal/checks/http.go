package checks

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/johan-becker/reachdoc/internal/netprobe"
)

// maxRedirects bounds the chain reachdoc will follow. Browsers stop at
// somewhere between 10 and 20; anything longer is a misconfiguration.
const maxRedirects = 10

// maxBodyPeek is how much of the final body is read before it is discarded.
// The body is never shown, only drained so the connection can be reused.
const maxBodyPeek = 4096

// HTTP makes the request a visitor would make and follows the redirect chain
// itself, so that the whole chain can be reported rather than only its end.
func HTTP() Check {
	return New("http", "HTTP response", runHTTP)
}

type hop struct {
	URL      string
	Status   int
	Location string
}

func runHTTP(ctx context.Context, env *Env) Result {
	if !env.Target.UsesHTTP() {
		return skip(fmt.Sprintf("The target is %s, so there is no HTTP request to make.", env.Target.Scheme))
	}
	if env.HTTP == nil {
		return warn("No HTTP client was configured, so no request was made.")
	}

	cctx, cancel := context.WithTimeout(ctx, env.timeout()*2)
	defer cancel()

	var (
		hops        []hop
		visited     = map[string]bool{}
		current     = env.Target.URL()
		finalHeader http.Header
		finalStatus int
	)

	for {
		if visited[current] {
			return redirectLoop(hops, current)
		}
		visited[current] = true

		req, err := http.NewRequestWithContext(cctx, http.MethodGet, current, nil)
		if err != nil {
			return fail(fmt.Sprintf("%s is not a URL that can be requested.", current)).withErr(err)
		}
		req.Header.Set("User-Agent", netprobe.UserAgent)
		req.Header.Set("Accept", "*/*")

		resp, err := env.HTTP.Do(req)
		if err != nil {
			return requestFailure(hops, current, err)
		}
		status := resp.StatusCode
		location := resp.Header.Get("Location")
		finalHeader = resp.Header
		finalStatus = status
		drain(resp)
		hops = append(hops, hop{URL: current, Status: status, Location: location})

		if !isRedirect(status) || location == "" {
			break
		}
		next, err := resolveLocation(current, location)
		if err != nil {
			return fail(fmt.Sprintf("The redirect from %s points at %q, which is not a usable URL.", current, location)).
				withDetail(chainDetail(hops)...).
				withFix("Fix the Location header the server sends; a relative path is fine, but it has to be a valid one.").
				withErr(err)
		}
		if len(hops) > maxRedirects {
			return fail(fmt.Sprintf("The request was redirected more than %d times without arriving anywhere.", maxRedirects)).
				withDetail(chainDetail(hops)...).
				withFix("Follow the chain above by hand; the repeated step is the misconfigured one.")
		}
		current = next
	}

	res := Result{Facts: map[string]any{
		"final_url":      current,
		"status":         finalStatus,
		"redirect_count": len(hops) - 1,
		"chain":          chainStringsOf(hops),
	}}
	res = res.withDetail(chainDetail(hops)...)

	if hsts := finalHeader.Get("Strict-Transport-Security"); hsts != "" {
		res.Facts["hsts"] = hsts
		res = res.withDetail("Strict-Transport-Security: " + hsts + " -- once a browser has seen this header it refuses plain HTTP for this name until the max-age runs out, so a broken certificate cannot be worked around by using http://.")
	}
	if server := finalHeader.Get("Server"); server != "" {
		res.Facts["server"] = server
		res = res.withDetail("Server: " + server)
	}
	if proxy := env.State.Proxy; proxy != "" {
		// The reverse-proxy step established that this name resolves into
		// somebody else's ranges, so this status came from their edge. A 5xx
		// here is theirs reporting on an origin reachdoc has not reached.
		res.Facts["proxied_by"] = proxy
		res = res.withDetail(fmt.Sprintf("This answer came from %s, not from this host: the name resolves into their ranges. A 5xx here is the proxy reporting on an origin it could not reach, and the origin is what has to be diagnosed.", proxy))
	}

	return httpVerdict(res, env, finalStatus, current, len(hops)-1)
}

func httpVerdict(res Result, env *Env, status int, finalURL string, redirects int) Result {
	switch {
	case status >= 200 && status < 300:
		summary := fmt.Sprintf("%s answered %d %s.", finalURL, status, http.StatusText(status))
		if redirects > 0 {
			summary = fmt.Sprintf("%s answered %d %s after %d redirect(s).", finalURL, status, http.StatusText(status), redirects)
		}
		return res.withStatus(StatusPass, summary)

	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		return res.withStatus(StatusWarn, fmt.Sprintf("%s answered %d %s.", finalURL, status, http.StatusText(status))).
			withDetail("The service is reachable and answering; it is refusing this particular request. Reachability is not the problem.").
			withFix("If that is the login wall, everything up to here works. If it is not, check the service's own access rules.")

	case status == http.StatusNotFound:
		return res.withStatus(StatusWarn, fmt.Sprintf("%s answered 404 Not Found.", finalURL)).
			withDetail("The server is reachable but has nothing at this path. A reverse proxy with no matching route answers exactly like this.").
			withFix(
				"Check the path, then check the proxy's routing rules for this host name.",
				fmt.Sprintf("Try the root of the site: %s://%s/", env.Target.Scheme, env.Target.Host),
			)

	case status == http.StatusBadGateway, status == http.StatusServiceUnavailable, status == http.StatusGatewayTimeout:
		return res.withStatus(StatusFail, fmt.Sprintf("%s answered %d %s: the proxy is reachable but the service behind it is not.", finalURL, status, http.StatusText(status))).
			withDetail(
				"This answer comes from the reverse proxy, not from the service. Everything on the network path works; the last hop, from the proxy to the application, does not.",
				"That is why the outside world sees an error page instead of a timeout.").
			withFix(
				"Check that the application is running and listening where the proxy expects it: systemctl status <service>, then confirm the port in the proxy's configuration.",
				"If the proxy runs in a container, 127.0.0.1 inside that container is the container itself, not the host. Use the host's LAN address or the container network's name.",
			)

	case status >= 500:
		return res.withStatus(StatusWarn, fmt.Sprintf("%s answered %d %s.", finalURL, status, http.StatusText(status))).
			withDetail("The request arrived and the application failed while handling it, so this is an application problem rather than a reachability one.").
			withFix("Check the service's own log for this request.")

	case isRedirect(status):
		return res.withStatus(StatusWarn, fmt.Sprintf("%s answered %d %s but sent no Location header.", finalURL, status, http.StatusText(status))).
			withFix("A redirect without a Location header is a bug in the server or the proxy in front of it.")
	}
	return res.withStatus(StatusWarn, fmt.Sprintf("%s answered %d %s.", finalURL, status, http.StatusText(status)))
}

// redirectLoop is the "redirects to https but TLS is broken" family: the chain
// comes back to a URL it has already visited.
func redirectLoop(hops []hop, repeated string) Result {
	res := fail(fmt.Sprintf("The redirects loop: %s is reached twice, so no browser ever arrives.", repeated)).
		withDetail(chainDetail(hops)...).
		withDetail("A browser shows this as ERR_TOO_MANY_REDIRECTS and never renders the page.")

	if loopsBetweenSchemes(hops) {
		return res.withDetail(
			"The loop runs between http and https, which is the classic reverse-proxy mistake: the proxy terminates TLS and forwards the request as plain HTTP, and the application sees plain HTTP and redirects to https, forever.").
			withFix(
				"Make the application trust the proxy's forwarded scheme. Send X-Forwarded-Proto: $scheme from the proxy, and turn on the application's trusted-proxy setting so it honours it.",
				"nginx: proxy_set_header X-Forwarded-Proto $scheme; Caddy and Traefik set it by default.",
				"Alternatively, stop the application redirecting to https at all and let the proxy do it.",
			).
			withFact("loop", "http-https")
	}
	return res.withFix(
		"Follow the chain above; two of the steps point at each other.",
		"A duplicated redirect rule -- one in the proxy and one in the application -- is the usual cause.",
	).withFact("loop", "same-url")
}

// requestFailure explains why a request never produced a response, with a
// separate message for the case where an http:// target redirects to https://
// and the certificate there is broken.
func requestFailure(hops []hop, current string, err error) Result {
	res := Result{Facts: map[string]any{"final_url": current, "chain": chainStringsOf(hops)}}
	res = res.withDetail(chainDetail(hops)...).withErr(err)

	if strings.HasPrefix(current, "https://") && isTLSError(err) {
		if len(hops) > 0 {
			return res.withStatus(StatusFail, "The site redirects to HTTPS, but the HTTPS side has a broken certificate, so nobody can get in either way.").
				withDetail(
					fmt.Sprintf("%s redirected to %s, and the TLS connection there failed: %v", hops[len(hops)-1].URL, current, err),
					"Plain HTTP does not work because it redirects away, and HTTPS does not work because the certificate is rejected. This is the loop that makes a site look completely dead while every individual piece appears configured.").
				withFix(
					"Fix the certificate first (see the TLS step above), or turn the HTTP-to-HTTPS redirect off until it is fixed so that at least plain HTTP works.",
				)
		}
		return res.withStatus(StatusFail, "The HTTPS request failed because the certificate was rejected.").
			withFix("See the TLS step above; the HTTP request cannot succeed until that is fixed.")
	}

	return res.withStatus(StatusFail, fmt.Sprintf("The HTTP request to %s failed.", current)).
		withDetail("Nothing answered, so the response cannot be examined.").
		withFix(
			"If the earlier steps passed, the service accepted a TCP connection but did not answer HTTP on it. That happens when the port serves a different protocol entirely.",
			fmt.Sprintf("Check by hand: curl -sv %s", current),
		)
}

func isRedirect(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

func isTLSError(err error) bool {
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "x509:") ||
		strings.Contains(text, "tls:") ||
		strings.Contains(text, "certificate")
}

func loopsBetweenSchemes(hops []hop) bool {
	var sawHTTP, sawHTTPS bool
	for _, h := range hops {
		if strings.HasPrefix(h.URL, "https://") {
			sawHTTPS = true
		} else if strings.HasPrefix(h.URL, "http://") {
			sawHTTP = true
		}
	}
	return sawHTTP && sawHTTPS
}

func resolveLocation(base, location string) (string, error) {
	baseURL, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(location)
	if err != nil {
		return "", err
	}
	resolved := baseURL.ResolveReference(ref)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return "", fmt.Errorf("redirect to unsupported scheme %q", resolved.Scheme)
	}
	return resolved.String(), nil
}

func chainDetail(hops []hop) []string {
	out := make([]string, 0, len(hops))
	for _, h := range hops {
		line := fmt.Sprintf("%d %s <- %s", h.Status, http.StatusText(h.Status), h.URL)
		if h.Location != "" {
			line += " -> " + h.Location
		}
		out = append(out, line)
	}
	return out
}

func chainStringsOf(hops []hop) []string {
	out := make([]string, 0, len(hops))
	for _, h := range hops {
		out = append(out, fmt.Sprintf("%d %s", h.Status, h.URL))
	}
	return out
}

// drain reads and closes a response body so that the connection can be reused
// and no goroutine is left waiting on it.
func drain(resp *http.Response) {
	if resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyPeek))
	_ = resp.Body.Close()
}
