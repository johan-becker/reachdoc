package netprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ProbeContract documents what an --external prober endpoint has to do. It is
// quoted verbatim by the CLI when the endpoint is missing or misbehaves.
const ProbeContract = `An external prober endpoint receives GET requests with "host" and "port" ` +
	`(as query parameters, or substituted for {host} and {port} in the URL) and answers either ` +
	`JSON {"open": true, "detail": "..."} or one plain-text word: open or closed.`

// HTTPExternalProber asks a third party to connect back to a host and port.
//
// reachdoc never calls this unless --external is given, because it means
// telling somebody else which port to knock on.
type HTTPExternalProber struct {
	Client   HTTPDoer
	Endpoint string
}

// NewHTTPExternalProber returns a prober that talks to endpoint.
//
// The client uses no proxy: the endpoint is one the user named, and sending
// the request to HTTPS_PROXY instead would hand their address and port to a
// third party they did not name.
func NewHTTPExternalProber(endpoint string, timeout time.Duration) *HTTPExternalProber {
	return &HTTPExternalProber{
		Client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				Proxy:               nil,
				DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
				TLSHandshakeTimeout: timeout,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		Endpoint: endpoint,
	}
}

// ErrNoProberEndpoint is returned when --external was requested without an
// endpoint to ask.
var ErrNoProberEndpoint = errors.New("no external prober endpoint configured")

func (p *HTTPExternalProber) ProbePort(ctx context.Context, host string, port int) (ExternalProbe, error) {
	if p.Endpoint == "" {
		return ExternalProbe{}, ErrNoProberEndpoint
	}
	if p.Client == nil {
		return ExternalProbe{}, ErrNotSupported
	}
	target, err := ProbeURL(p.Endpoint, host, port)
	if err != nil {
		return ExternalProbe{}, err
	}
	// The endpoint is reported and written into --json, which is exactly the
	// artefact people paste into a bug report, so the credentials only ever go
	// on the wire.
	shown := RedactURL(target)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return ExternalProbe{}, err
	}
	req.Header.Set("Accept", "application/json, text/plain")
	req.Header.Set("User-Agent", UserAgent)

	resp, err := p.Client.Do(req)
	if err != nil {
		return ExternalProbe{}, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return ExternalProbe{Endpoint: shown}, fmt.Errorf("the prober answered HTTP %d", resp.StatusCode)
	}
	body, err := readLimited(resp.Body, maxProbeBody)
	if err != nil {
		return ExternalProbe{Endpoint: shown}, err
	}
	open, detail, err := ParseProbeAnswer(body)
	if err != nil {
		return ExternalProbe{Endpoint: shown}, err
	}
	return ExternalProbe{Open: open, Endpoint: shown, Detail: detail}, nil
}

// maxProbeBody caps how much of a prober's answer is read.
const maxProbeBody = 4096

// ProbeURL builds the request URL for an endpoint. {host} and {port} are
// substituted where the endpoint contains them; otherwise they are appended as
// query parameters.
func ProbeURL(endpoint, host string, port int) (string, error) {
	if strings.Contains(endpoint, "{host}") || strings.Contains(endpoint, "{port}") {
		return strings.NewReplacer(
			"{host}", url.QueryEscape(host),
			"{port}", fmt.Sprint(port),
		).Replace(endpoint), nil
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("cannot parse prober endpoint %q: %w", endpoint, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("prober endpoint %q must be an http or https URL", endpoint)
	}
	q := u.Query()
	q.Set("host", host)
	q.Set("port", fmt.Sprint(port))
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// RedactURL removes the password from a URL's userinfo, so that an endpoint
// with credentials in it can be reported without printing them. A private
// prober authenticated by a token in the URL is the normal case, and the
// endpoint ends up in --json output.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	if _, hasPassword := u.User.Password(); hasPassword {
		u.User = url.UserPassword(u.User.Username(), "xxxxx")
	} else {
		// A bare userinfo is a token far more often than it is a user name.
		u.User = url.User("xxxxx")
	}
	return u.String()
}

// ParseProbeAnswer reads a prober's response body.
//
// Two shapes are accepted so that a self-hosted prober can be a three-line
// shell script if that is all somebody wants: a JSON object with an "open" (or
// "reachable") boolean, or a single plain-text word.
func ParseProbeAnswer(body []byte) (open bool, detail string, err error) {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return false, "", errors.New("the prober answered with an empty body")
	}
	if strings.HasPrefix(text, "{") {
		var answer struct {
			Open      *bool  `json:"open"`
			Reachable *bool  `json:"reachable"`
			Detail    string `json:"detail"`
			Message   string `json:"message"`
			Error     string `json:"error"`
		}
		if jerr := json.Unmarshal([]byte(text), &answer); jerr != nil {
			return false, "", fmt.Errorf("the prober answered malformed JSON: %w", jerr)
		}
		detail = firstNonEmpty(answer.Detail, answer.Message)
		switch {
		case answer.Open != nil:
			return *answer.Open, detail, nil
		case answer.Reachable != nil:
			return *answer.Reachable, detail, nil
		case answer.Error != "":
			return false, detail, fmt.Errorf("the prober reported an error: %s", truncate(answer.Error, 200))
		default:
			return false, detail, errors.New(`the prober's JSON has neither an "open" nor a "reachable" field`)
		}
	}

	word := strings.ToLower(strings.Fields(text)[0])
	word = strings.Trim(word, `".,`)
	switch word {
	case "open", "true", "yes", "1", "reachable", "success":
		return true, text, nil
	case "closed", "false", "no", "0", "unreachable", "filtered", "timeout":
		return false, text, nil
	default:
		return false, "", fmt.Errorf("the prober answered %q, which is neither open nor closed", truncate(text, 80))
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
