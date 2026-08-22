package checks

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

// testTime is the fixed clock every check test runs against.
var testTime = time.Date(2026, 3, 14, 12, 0, 0, 0, time.UTC)

func testEnv(t *testing.T, target string) *Env {
	t.Helper()
	tgt, err := ParseTarget(target, 0)
	if err != nil {
		t.Fatalf("ParseTarget(%q): %v", target, err)
	}
	return &Env{
		Target:  tgt,
		State:   NewState(),
		Timeout: time.Second,
		GOOS:    "linux",
		Now:     func() time.Time { return testTime },
	}
}

// wantStatus fails the test unless the result has the expected status, printing
// the whole result so a mismatch is easy to read.
func wantStatus(t *testing.T, got Result, want Status) {
	t.Helper()
	if got.Status != want {
		t.Fatalf("status = %q, want %q\nsummary: %s\ndetail: %v\nfix: %v\nerr: %s",
			got.Status, want, got.Summary, got.Detail, got.Fix, got.Err)
	}
}

// wantMentions fails the test unless the rendered result contains every needle,
// which is how the tests assert that an explanation actually explains.
func wantMentions(t *testing.T, got Result, needles ...string) {
	t.Helper()
	haystack := strings.ToLower(strings.Join(append(append([]string{got.Summary}, got.Detail...), got.Fix...), "\n"))
	for _, n := range needles {
		if !strings.Contains(haystack, strings.ToLower(n)) {
			t.Errorf("result does not mention %q\n---\n%s\n---", n, haystack)
		}
	}
}

// lanInterfaces is a plausible home-server interface list: loopback, a wired
// interface with a private IPv4 and a global IPv6, and a down interface.
func lanInterfaces() *fake.Interfaces {
	return &fake.Interfaces{List: []netprobe.Interface{
		fake.Iface("lo", true, true, "127.0.0.1/8", "::1/128"),
		fake.Iface("enp3s0", true, false, "192.168.1.50/24", "2a02:8071:3d1:1a00::50/64", "fe80::1/64"),
		fake.Iface("wlan0", false, false, "192.168.1.77/24"),
	}}
}

// errNoPublicAddress is what the fake discoverer returns when a test wants a
// family to be undiscoverable.
var errNoPublicAddress = errors.New("no endpoint reported an address")
