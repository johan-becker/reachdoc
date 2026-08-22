package netprobe

import (
	"context"
	"errors"
	"testing"

	"strings"
)

// Real output, trimmed: a service bound to loopback only (the classic
// self-hosting mistake), sshd on the wildcard, and one socket bound to a
// specific LAN address.
const procNetTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1FA0 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 30612 1 0000000000000000 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 21361 1 0000000000000000 100 0 0 10 0
   2: 3201A8C0:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 30987 1 0000000000000000 100 0 0 10 0
   3: 0100007F:0035 0100007F:CFCE 01 00000000:00000000 00:00000000 00000000   101        0 19231 1 0000000000000000 20 4 30 10 -1
`

const procNetTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 21363 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:1FA0 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 31201 1 0000000000000000 100 0 0 10 0
`

func TestParseProcNetTCP(t *testing.T) {
	got, err := ParseProcNetTCP([]byte(procNetTCP), "tcp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"127.0.0.1:8096", "0.0.0.0:22", "192.168.1.50:443"}
	if len(got) != len(want) {
		t.Fatalf("got %d listeners %v, want %d (established sockets must be skipped)", len(got), got, len(want))
	}
	for i, w := range want {
		if got[i].Addr.String() != w {
			t.Errorf("listener %d = %s, want %s", i, got[i].Addr, w)
		}
		if got[i].Proto != "tcp" {
			t.Errorf("listener %d proto = %s", i, got[i].Proto)
		}
	}
}

func TestParseProcNetTCP6(t *testing.T) {
	got, err := ParseProcNetTCP6Helper(t, procNetTCP6)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"[::]:22", "[::1]:8096"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i, w := range want {
		if got[i].Addr.String() != w {
			t.Errorf("listener %d = %s, want %s", i, got[i].Addr, w)
		}
	}
}

// ParseProcNetTCP6Helper keeps the v6 test readable.
func ParseProcNetTCP6Helper(t *testing.T, data string) ([]Listener, error) {
	t.Helper()
	return ParseProcNetTCP([]byte(data), "tcp6")
}

func TestParseProcNetTCPMalformed(t *testing.T) {
	// Truncated and nonsense lines are skipped rather than failing the parse:
	// a partial read of /proc must not take the whole diagnosis down.
	data := `  sl  local_address rem_address   st
   0: NOTHEX:1FA0 00000000:0000 0A
   1: 0100007F 00000000:0000 0A
   2: 0100007F:ZZZZ 00000000:0000 0A
   3: 0100007F:1FA0 00000000:0000 0A x x x x
`
	got, err := ParseProcNetTCP([]byte(data), "tcp")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0].Addr.String() != "127.0.0.1:8096" {
		t.Fatalf("got %v, want only the one well-formed line", got)
	}
}

const lsofOutput = `COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
jellyfin  61234  johan   28u  IPv4 0x5c1f2a3b4c5d6e7f      0t0  TCP 127.0.0.1:8096 (LISTEN)
sshd        456   root    3u  IPv6 0x1a2b3c4d5e6f7a8b      0t0  TCP *:22 (LISTEN)
nginx      9871   root    6u  IPv4 0x9f8e7d6c5b4a3928      0t0  TCP 192.168.1.50:443 (LISTEN)
Dropbox    3312  johan   19u  IPv6 0x0a1b2c3d4e5f6071      0t0  TCP [::1]:17600 (LISTEN)
Spotify    2210  johan   88u  IPv4 0x7766554433221100      0t0  TCP 10.0.0.4:57621->10.0.0.9:443 (ESTABLISHED)
`

func TestParseLsof(t *testing.T) {
	got, err := ParseLsof([]byte(lsofOutput))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []struct {
		addr    string
		proto   string
		pid     int
		process string
	}{
		{"127.0.0.1:8096", "tcp", 61234, "jellyfin"},
		{"0.0.0.0:22", "tcp6", 456, "sshd"},
		{"192.168.1.50:443", "tcp", 9871, "nginx"},
		{"[::1]:17600", "tcp6", 3312, "Dropbox"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d listeners %v, want %d", len(got), got, len(want))
	}
	for i, w := range want {
		if got[i].Addr.String() != w.addr {
			t.Errorf("listener %d addr = %s, want %s", i, got[i].Addr, w.addr)
		}
		if got[i].Proto != w.proto {
			t.Errorf("listener %d proto = %s, want %s", i, got[i].Proto, w.proto)
		}
		if got[i].PID != w.pid || got[i].Process != w.process {
			t.Errorf("listener %d process = %s/%d, want %s/%d", i, got[i].Process, got[i].PID, w.process, w.pid)
		}
	}
}

const netstatBSD = `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  127.0.0.1.8096         *.*                    LISTEN
tcp6       0      0  *.22                   *.*                    LISTEN
tcp46      0      0  *.3000                 *.*                    LISTEN
tcp6       0      0  fe80::1%lo0.5000       *.*                    LISTEN
tcp4       0      0  192.168.1.50.443       *.*                    LISTEN
tcp4       0      0  192.168.1.50.52344     140.82.113.26.443      ESTABLISHED
udp4       0      0  *.5353                 *.*
`

func TestParseNetstatBSD(t *testing.T) {
	got, err := ParseNetstatBSD([]byte(netstatBSD))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"127.0.0.1:8096", "0.0.0.0:22", "0.0.0.0:3000", "[fe80::1]:5000", "192.168.1.50:443"}
	if len(got) != len(want) {
		t.Fatalf("got %d listeners %v, want %d", len(got), got, len(want))
	}
	for i, w := range want {
		if got[i].Addr.String() != w {
			t.Errorf("listener %d = %s, want %s", i, got[i].Addr, w)
		}
	}
	if got[1].Proto != "tcp6" {
		t.Errorf("wildcard tcp6 listener proto = %s", got[1].Proto)
	}
}

const netstatWindows = `
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1044
  TCP    127.0.0.1:8096         0.0.0.0:0              LISTENING       6712
  TCP    192.168.1.50:139       0.0.0.0:0              LISTENING       4
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    192.168.1.50:52344     140.82.113.26:443      ESTABLISHED     9012
`

func TestParseNetstatWindows(t *testing.T) {
	got, err := ParseNetstatWindows([]byte(netstatWindows))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []struct {
		addr string
		pid  int
	}{
		{"0.0.0.0:135", 1044},
		{"127.0.0.1:8096", 6712},
		{"192.168.1.50:139", 4},
		{"[::]:445", 4},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d listeners %v, want %d", len(got), got, len(want))
	}
	for i, w := range want {
		if got[i].Addr.String() != w.addr || got[i].PID != w.pid {
			t.Errorf("listener %d = %s pid %d, want %s pid %d", i, got[i].Addr, got[i].PID, w.addr, w.pid)
		}
	}
}

type fileMap map[string][]byte

func (f fileMap) read(name string) ([]byte, error) {
	if b, ok := f[name]; ok {
		return b, nil
	}
	return nil, errors.New("no such file")
}

type stubCommander struct {
	paths  map[string]string
	out    map[string][]byte
	errs   map[string]error
	runs   []string
	failed bool
}

func (c *stubCommander) LookPath(name string) (string, error) {
	if p, ok := c.paths[name]; ok {
		return p, nil
	}
	return "", errors.New("not found")
}

func (c *stubCommander) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := strings.TrimSpace(name + " " + strings.Join(args, " "))
	c.runs = append(c.runs, key)
	return c.out[key], c.errs[key]
}

func TestSystemListenersLinuxUsesProc(t *testing.T) {
	files := fileMap{
		"/proc/net/tcp":  []byte(procNetTCP),
		"/proc/net/tcp6": []byte(procNetTCP6),
	}
	l := &SystemListeners{GOOS: "linux", ReadFile: files.read}
	got, err := l.Listeners(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("got %d listeners, want 5 (both address families)", len(got))
	}
	if l.Source() != "/proc/net/tcp" {
		t.Errorf("Source() = %q", l.Source())
	}
}

func TestSystemListenersFallsBackToCommands(t *testing.T) {
	cmd := &stubCommander{
		paths: map[string]string{"lsof": "/usr/sbin/lsof"},
		out:   map[string][]byte{"lsof -nP -iTCP -sTCP:LISTEN": []byte(lsofOutput)},
	}
	l := &SystemListeners{GOOS: "darwin", Cmd: cmd, ReadFile: fileMap{}.read}
	got, err := l.Listeners(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("got %d listeners, want 4", len(got))
	}
	if l.Source() != "lsof" {
		t.Errorf("Source() = %q, want lsof", l.Source())
	}
}

func TestSystemListenersFallsBackToNetstatWhenLsofMissing(t *testing.T) {
	cmd := &stubCommander{
		paths: map[string]string{"netstat": "/usr/sbin/netstat"},
		out:   map[string][]byte{"netstat -an": []byte(netstatBSD)},
	}
	l := &SystemListeners{GOOS: "darwin", Cmd: cmd, ReadFile: fileMap{}.read}
	got, err := l.Listeners(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("got %d listeners, want 5", len(got))
	}
	if l.Source() != "netstat -an" {
		t.Errorf("Source() = %q", l.Source())
	}
}

func TestSystemListenersUnsupported(t *testing.T) {
	l := &SystemListeners{GOOS: "plan9", Cmd: &stubCommander{}, ReadFile: fileMap{}.read}
	if _, err := l.Listeners(context.Background()); err == nil {
		t.Fatal("expected an error when nothing can enumerate listeners")
	}
	if l.Source() != "unknown" {
		t.Errorf("Source() = %q, want unknown", l.Source())
	}
}
