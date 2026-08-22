package netprobe

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// echo builds a plain-text response the way the echo endpoints answer.
func echo(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       nopBody(body),
	}
}

func TestHTTPPublicIPDiscoversV4(t *testing.T) {
	doer := &recordingDoer{responses: map[string]*http.Response{
		"https://echo.example/v4": echo("45.83.12.9\n"),
	}}
	d := &HTTPPublicIP{ClientV4: doer, V4Endpoints: []string{"https://echo.example/v4"}}

	got, err := d.DiscoverV4(context.Background())
	if err != nil {
		t.Fatalf("DiscoverV4: %v", err)
	}
	if got.Addr.String() != "45.83.12.9" {
		t.Errorf("addr = %s", got.Addr)
	}
	if got.Source != "https://echo.example/v4" {
		t.Errorf("source = %s", got.Source)
	}
	if ua := doer.lastRequest.Header.Get("User-Agent"); !strings.HasPrefix(ua, "reachdoc/") {
		t.Errorf("User-Agent = %q, want it to identify reachdoc", ua)
	}
}

func TestHTTPPublicIPFallsThroughToTheNextEndpoint(t *testing.T) {
	doer := &recordingDoer{
		responses: map[string]*http.Response{
			"https://b.example": {StatusCode: 500, Status: "500 Internal Server Error", Body: nopBody("boom")},
			"https://c.example": echo("<html>we are a captive portal</html>"),
			"https://d.example": echo("2a02:8071:3d1:1a00::50"),
		},
		errs: map[string]error{"https://a.example": errors.New("connection refused")},
	}
	d := &HTTPPublicIP{
		ClientV6:    doer,
		V6Endpoints: []string{"https://a.example", "https://b.example", "https://c.example", "https://d.example"},
	}

	got, err := d.DiscoverV6(context.Background())
	if err != nil {
		t.Fatalf("DiscoverV6: %v", err)
	}
	if got.Addr.String() != "2a02:8071:3d1:1a00::50" {
		t.Errorf("addr = %s", got.Addr)
	}
	if len(doer.urls) != 4 {
		t.Errorf("asked %v, want every endpoint to be tried in order", doer.urls)
	}
}

func TestHTTPPublicIPRejectsTheWrongAddressFamily(t *testing.T) {
	doer := &recordingDoer{responses: map[string]*http.Response{
		"https://echo.example": echo("2a02:8071:3d1:1a00::50"),
	}}
	d := &HTTPPublicIP{ClientV4: doer, V4Endpoints: []string{"https://echo.example"}}

	_, err := d.DiscoverV4(context.Background())
	if err == nil {
		t.Fatal("want an error when a v6 address is offered as the v4 answer")
	}
	if !strings.Contains(err.Error(), "not IPv4") {
		t.Errorf("error = %v", err)
	}
}

func TestHTTPPublicIPUnmapsIPv4In6(t *testing.T) {
	doer := &recordingDoer{responses: map[string]*http.Response{
		"https://echo.example": echo("::ffff:45.83.12.9"),
	}}
	d := &HTTPPublicIP{ClientV4: doer, V4Endpoints: []string{"https://echo.example"}}

	got, err := d.DiscoverV4(context.Background())
	if err != nil {
		t.Fatalf("DiscoverV4: %v", err)
	}
	if got.Addr.String() != "45.83.12.9" {
		t.Errorf("addr = %s, want the embedded IPv4 address", got.Addr)
	}
}

func TestHTTPPublicIPWithoutClientIsNotSupported(t *testing.T) {
	d := &HTTPPublicIP{}
	if _, err := d.DiscoverV4(context.Background()); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("err = %v, want ErrNotSupported", err)
	}
}

func TestNewHTTPPublicIPPinsAddressFamiliesAndSkipsProxies(t *testing.T) {
	d := NewHTTPPublicIP(time.Second)
	for name, client := range map[string]HTTPDoer{"v4": d.ClientV4, "v6": d.ClientV6} {
		c, ok := client.(*http.Client)
		if !ok {
			t.Fatalf("%s client is %T", name, client)
		}
		tr, ok := c.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("%s transport is %T", name, c.Transport)
		}
		// A proxy would report the proxy's address, which is the wrong answer.
		if tr.Proxy != nil {
			t.Errorf("%s client goes through a proxy", name)
		}
		if tr.DialContext == nil {
			t.Errorf("%s client does not pin its address family", name)
		}
	}
}
