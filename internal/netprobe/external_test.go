package netprobe

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestProbeURL(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		host     string
		port     int
		want     string
		wantErr  bool
	}{
		{
			name:     "query parameters are appended",
			endpoint: "https://probe.example/check",
			host:     "45.83.12.9",
			port:     8096,
			want:     "https://probe.example/check?host=45.83.12.9&port=8096",
		},
		{
			name:     "existing query is preserved",
			endpoint: "https://probe.example/check?token=abc",
			host:     "45.83.12.9",
			port:     443,
			want:     "https://probe.example/check?host=45.83.12.9&port=443&token=abc",
		},
		{
			name:     "placeholders win over query parameters",
			endpoint: "https://probe.example/{host}/{port}",
			host:     "45.83.12.9",
			port:     8096,
			want:     "https://probe.example/45.83.12.9/8096",
		},
		{
			name:     "a host placeholder is escaped",
			endpoint: "https://probe.example/?h={host}&p={port}",
			host:     "media.example.com",
			port:     80,
			want:     "https://probe.example/?h=media.example.com&p=80",
		},
		{
			name:     "a non-http endpoint is rejected",
			endpoint: "ftp://probe.example/",
			wantErr:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ProbeURL(tc.endpoint, tc.host, tc.port)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ProbeURL(%q) = %q, want an error", tc.endpoint, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ProbeURL(%q): %v", tc.endpoint, err)
			}
			if got != tc.want {
				t.Errorf("ProbeURL(%q) = %q, want %q", tc.endpoint, got, tc.want)
			}
		})
	}
}

func TestParseProbeAnswer(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantOpen   bool
		wantDetail string
		wantErr    bool
	}{
		{name: "json open", body: `{"open":true,"detail":"connected in 41ms"}`, wantOpen: true, wantDetail: "connected in 41ms"},
		{name: "json closed", body: `{"open":false,"message":"timed out"}`, wantDetail: "timed out"},
		{name: "json reachable alias", body: `{"reachable":true}`, wantOpen: true},
		{name: "json error field", body: `{"error":"rate limited"}`, wantErr: true},
		{name: "json without a verdict", body: `{"detail":"hello"}`, wantErr: true},
		{name: "malformed json", body: `{"open":`, wantErr: true},
		{name: "plain open", body: "open\n", wantOpen: true, wantDetail: "open"},
		{name: "plain closed", body: "closed", wantDetail: "closed"},
		{name: "plain filtered", body: "filtered by an upstream device", wantDetail: "filtered by an upstream device"},
		{name: "empty", body: "   ", wantErr: true},
		{name: "unintelligible", body: "maybe?", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			open, detail, err := ParseProbeAnswer([]byte(tc.body))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseProbeAnswer(%q) = (%v, %q, nil), want an error", tc.body, open, detail)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseProbeAnswer(%q): %v", tc.body, err)
			}
			if open != tc.wantOpen {
				t.Errorf("open = %v, want %v", open, tc.wantOpen)
			}
			if tc.wantDetail != "" && detail != tc.wantDetail {
				t.Errorf("detail = %q, want %q", detail, tc.wantDetail)
			}
		})
	}
}

func TestHTTPExternalProberReportsAnOpenPort(t *testing.T) {
	doer := &recordingDoer{responses: map[string]*http.Response{
		"https://probe.example/?host=45.83.12.9&port=8096": {
			StatusCode: 200, Status: "200 OK",
			Body: nopBody(`{"open":true,"detail":"SYN-ACK in 38ms"}`),
		},
	}}
	p := &HTTPExternalProber{Client: doer, Endpoint: "https://probe.example/"}

	got, err := p.ProbePort(context.Background(), "45.83.12.9", 8096)
	if err != nil {
		t.Fatalf("ProbePort: %v", err)
	}
	if !got.Open || got.Detail != "SYN-ACK in 38ms" {
		t.Errorf("probe = %+v", got)
	}
	if got.Endpoint != "https://probe.example/?host=45.83.12.9&port=8096" {
		t.Errorf("endpoint = %q", got.Endpoint)
	}
}

func TestHTTPExternalProberSurfacesHTTPErrors(t *testing.T) {
	doer := &recordingDoer{responses: map[string]*http.Response{
		"https://probe.example/?host=h&port=1": {StatusCode: 429, Status: "429 Too Many Requests", Body: nopBody("slow down")},
	}}
	p := &HTTPExternalProber{Client: doer, Endpoint: "https://probe.example/"}

	_, err := p.ProbePort(context.Background(), "h", 1)
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("err = %v, want the status code to be reported", err)
	}
}

func TestHTTPExternalProberWithoutEndpoint(t *testing.T) {
	p := &HTTPExternalProber{Client: &recordingDoer{}}
	if _, err := p.ProbePort(context.Background(), "h", 1); !errors.Is(err, ErrNoProberEndpoint) {
		t.Fatalf("err = %v, want ErrNoProberEndpoint", err)
	}
}

// A private prober is normally authenticated by a token in the URL, and the
// endpoint is copied into --json, which is exactly the artefact people paste
// into a bug report.
func TestProbePortRedactsCredentialsInTheReportedEndpoint(t *testing.T) {
	doer := &recordingDoer{responses: map[string]*http.Response{
		"https://reachdoc:s3cr3t@probe.example.net/check?host=203.0.113.10&port=8096": {
			StatusCode: 200, Status: "200 OK", Body: nopBody("open"),
		},
	}}
	prober := &HTTPExternalProber{Endpoint: "https://reachdoc:s3cr3t@probe.example.net/check", Client: doer}

	got, err := prober.ProbePort(context.Background(), "203.0.113.10", 8096)
	if err != nil {
		t.Fatalf("ProbePort: %v", err)
	}
	if strings.Contains(got.Endpoint, "s3cr3t") {
		t.Errorf("reported endpoint leaks the password: %s", got.Endpoint)
	}
	if !strings.Contains(got.Endpoint, "reachdoc") {
		t.Errorf("reported endpoint = %s, want the user name kept", got.Endpoint)
	}
	// The real credentials still have to go on the wire.
	if len(doer.urls) != 1 || !strings.Contains(doer.urls[0], "s3cr3t") {
		t.Errorf("request URLs = %v, want the credentials sent", doer.urls)
	}
}

func TestRedactURL(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"https://probe.example/check", "https://probe.example/check"},
		{"https://user:pw@probe.example/check", "https://user:xxxxx@probe.example/check"},
		{"https://tokenonly@probe.example/check", "https://xxxxx@probe.example/check"},
		{"::not a url::", "::not a url::"},
	}
	for _, tc := range tests {
		if got := RedactURL(tc.in); got != tc.want {
			t.Errorf("RedactURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
