package checks

import (
	"context"
	"errors"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func TestLocalListenerLoopbackOnly(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Listeners = &fake.Listeners{Src: "/proc/net/tcp", List: []netprobe.Listener{
		fake.Listening("127.0.0.1:8096", 61234, "jellyfin"),
		fake.Listening("0.0.0.0:22", 456, "sshd"),
	}}

	got := runLocalListener(context.Background(), env)

	wantStatus(t, got, StatusFail)
	if env.State.Bind != BindLoopback {
		t.Errorf("bind scope = %q, want %q", env.State.Bind, BindLoopback)
	}
	// The message has to do the teaching: name the address, say why it cannot
	// work, and say what to change.
	wantMentions(t, got,
		"127.0.0.1",
		"loopback",
		"0.0.0.0",
		"jellyfin",
		"docker",
		"reverse proxy",
	)
	if got.Facts["bind_scope"] != string(BindLoopback) {
		t.Errorf("facts = %v", got.Facts)
	}
}

func TestLocalListenerIPv6LoopbackOnly(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Listeners = &fake.Listeners{List: []netprobe.Listener{fake.Listening("[::1]:8096", 0, "")}}

	got := runLocalListener(context.Background(), env)
	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "::1")
}

func TestLocalListenerWildcard(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Listeners = &fake.Listeners{List: []netprobe.Listener{fake.Listening("0.0.0.0:8096", 900, "caddy")}}

	got := runLocalListener(context.Background(), env)
	wantStatus(t, got, StatusPass)
	if env.State.Bind != BindWildcard {
		t.Errorf("bind scope = %q, want %q", env.State.Bind, BindWildcard)
	}
}

func TestLocalListenerIPv6WildcardIsFlagged(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Listeners = &fake.Listeners{List: []netprobe.Listener{fake.Listening("[::]:8096", 900, "caddy")}}

	got := runLocalListener(context.Background(), env)
	wantStatus(t, got, StatusPass)
	wantMentions(t, got, "bindv6only")
}

func TestLocalListenerWildcardWinsOverLoopback(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Listeners = &fake.Listeners{List: []netprobe.Listener{
		fake.Listening("127.0.0.1:8096", 1, "a"),
		fake.Listening("0.0.0.0:8096", 2, "b"),
	}}

	got := runLocalListener(context.Background(), env)
	wantStatus(t, got, StatusPass)
	if env.State.Bind != BindWildcard {
		t.Errorf("bind scope = %q, want %q", env.State.Bind, BindWildcard)
	}
}

func TestLocalListenerSpecificAddress(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Listeners = &fake.Listeners{List: []netprobe.Listener{fake.Listening("192.168.1.50:8096", 3, "plex")}}

	got := runLocalListener(context.Background(), env)
	wantStatus(t, got, StatusPass)
	if env.State.Bind != BindSpecific {
		t.Errorf("bind scope = %q, want %q", env.State.Bind, BindSpecific)
	}
	wantMentions(t, got, "192.168.1.50", "dhcp")
}

func TestLocalListenerNothingListening(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Listeners = &fake.Listeners{List: []netprobe.Listener{
		fake.Listening("0.0.0.0:22", 456, "sshd"),
		fake.Listening("0.0.0.0:8097", 999, "jellyfin"),
	}}

	got := runLocalListener(context.Background(), env)
	wantStatus(t, got, StatusFail)
	if env.State.Bind != BindNone {
		t.Errorf("bind scope = %q, want %q", env.State.Bind, BindNone)
	}
	// A neighbouring port is the usual explanation, so it must be surfaced.
	wantMentions(t, got, "8097", "docker")
}

func TestLocalListenerFallsBackToProbingWhenEnumerationFails(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Listeners = &fake.Listeners{Err: errors.New("permission denied")}
	env.Dialer = &fake.Dialer{Outcomes: map[string]netprobe.DialOutcome{
		"127.0.0.1:8096": netprobe.OutcomeConnected,
	}}

	got := runLocalListener(context.Background(), env)
	wantStatus(t, got, StatusWarn)
	wantMentions(t, got, "permission denied", "127.0.0.1:8096")
	if env.State.Bind != BindUnknown {
		t.Errorf("bind scope = %q, want %q", env.State.Bind, BindUnknown)
	}
}

func TestLocalListenerProbeFallbackFailsWhenNothingAnswers(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Listeners = &fake.Listeners{Err: netprobe.ErrNotSupported}
	env.Dialer = &fake.Dialer{Default: netprobe.OutcomeRefused}

	got := runLocalListener(context.Background(), env)
	wantStatus(t, got, StatusFail)
	if env.State.Bind != BindNone {
		t.Errorf("bind scope = %q, want %q", env.State.Bind, BindNone)
	}
}

func TestLocalListenerSkipsRemoteTargets(t *testing.T) {
	env := testEnv(t, "203.0.113.9:8096")
	env.Interfaces = lanInterfaces()
	env.Listeners = &fake.Listeners{List: []netprobe.Listener{fake.Listening("127.0.0.1:8096", 1, "x")}}

	got := runLocalListener(context.Background(), env)
	wantStatus(t, got, StatusSkip)
	wantMentions(t, got, "not an address of this machine")
}

func TestLocalListenerRunsForLocalIPTarget(t *testing.T) {
	env := testEnv(t, "192.168.1.50:8096")
	env.Interfaces = lanInterfaces()
	env.Listeners = &fake.Listeners{List: []netprobe.Listener{fake.Listening("127.0.0.1:8096", 1, "x")}}

	got := runLocalListener(context.Background(), env)
	wantStatus(t, got, StatusFail)
}

func TestClassifyBind(t *testing.T) {
	tests := []struct {
		name  string
		addrs []string
		want  BindScope
	}{
		{"loopback v4", []string{"127.0.0.1:80"}, BindLoopback},
		{"loopback v6", []string{"[::1]:80"}, BindLoopback},
		{"both loopbacks", []string{"127.0.0.1:80", "[::1]:80"}, BindLoopback},
		{"wildcard v4", []string{"0.0.0.0:80"}, BindWildcard},
		{"wildcard v6", []string{"[::]:80"}, BindWildcard},
		{"specific", []string{"192.168.1.50:80"}, BindSpecific},
		{"specific plus loopback", []string{"127.0.0.1:80", "192.168.1.50:80"}, BindSpecific},
		{"wildcard beats all", []string{"127.0.0.1:80", "192.168.1.50:80", "0.0.0.0:80"}, BindWildcard},
		{"none", nil, BindUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var listeners []netprobe.Listener
			for _, a := range tc.addrs {
				listeners = append(listeners, fake.Listening(a, 0, ""))
			}
			got, _ := classifyBind(listeners)
			if got != tc.want {
				t.Fatalf("classifyBind(%v) = %q, want %q", tc.addrs, got, tc.want)
			}
		})
	}
}
