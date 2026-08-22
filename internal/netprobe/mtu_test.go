package netprobe

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

func TestParseIPRouteGet(t *testing.T) {
	tests := []struct {
		name      string
		text      string
		wantIface string
		wantMTU   int
	}{
		{
			name:      "an ordinary route with nothing cached",
			text:      "1.1.1.1 via 192.168.1.1 dev enp3s0 src 192.168.1.50 uid 1000\n    cache\n",
			wantIface: "enp3s0",
		},
		{
			// The interesting one: something already sent a packet that was
			// too big, and the kernel wrote down how big is too big.
			name:      "a cached path MTU from a PPPoE line",
			text:      "45.83.12.9 via 192.168.1.1 dev enp3s0 src 192.168.1.50 uid 1000\n    cache expires 594sec mtu 1492\n",
			wantIface: "enp3s0",
			wantMTU:   1492,
		},
		{
			name:      "an MTU pinned with lock",
			text:      "10.0.0.5 dev wg0 src 10.0.0.1 uid 1000 \n    cache mtu lock 1420\n",
			wantIface: "wg0",
			wantMTU:   1420,
		},
		{
			name:      "an IPv6 route",
			text:      "2606:4700:4700::1111 from :: via fe80::1 dev enp3s0 src 2a02:8071:3d1:1a00::50 metric 1024 pref medium\n",
			wantIface: "enp3s0",
		},
		{
			name: "an error rather than a route",
			text: "RTNETLINK answers: Network is unreachable\n",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			iface, mtu := ParseIPRouteGet(tc.text)
			if iface != tc.wantIface {
				t.Errorf("interface = %q, want %q", iface, tc.wantIface)
			}
			if mtu != tc.wantMTU {
				t.Errorf("mtu = %d, want %d", mtu, tc.wantMTU)
			}
		})
	}
}

// The macOS and BSD form puts the numbers in a column under a header row, so
// the parser has to count columns rather than look for a keyword.
const macRouteGet = `   route to: 1.1.1.1
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1492         0
`

func TestParseRouteGet(t *testing.T) {
	iface, mtu := ParseRouteGet(macRouteGet)
	if iface != "en0" {
		t.Errorf("interface = %q, want en0", iface)
	}
	if mtu != 1492 {
		t.Errorf("mtu = %d, want 1492", mtu)
	}
}

func TestParseRouteGetWithAKeyedMTU(t *testing.T) {
	// Some BSDs print it as a keyed field instead of a column.
	iface, mtu := ParseRouteGet("  interface: em0\n        mtu: 1500\n")
	if iface != "em0" || mtu != 1500 {
		t.Errorf("interface, mtu = %q, %d, want em0, 1500", iface, mtu)
	}
}

func TestParseRouteGetIgnoresAMisalignedTable(t *testing.T) {
	// A header row with no matching value row must not be read as a value.
	_, mtu := ParseRouteGet(" recvpipe  sendpipe  mtu\n")
	if mtu != 0 {
		t.Errorf("mtu = %d, want 0", mtu)
	}
}

const netshSubinterfaces = `
   MTU  MediaSenseState   Bytes In  Bytes Out  Interface
------  ---------------  ---------  ---------  -------------
  1500                1  145273472   32837465  Ethernet
  1492                1    1029384     239847  PPPoE Broadband
4294967295            1          0          0  Loopback Pseudo-Interface 1
`

func TestParseNetshSubinterfaces(t *testing.T) {
	got := ParseNetshSubinterfaces(netshSubinterfaces)
	if got["Ethernet"] != 1500 {
		t.Errorf("Ethernet MTU = %d, want 1500", got["Ethernet"])
	}
	if got["PPPoE Broadband"] != 1492 {
		t.Errorf("PPPoE Broadband MTU = %d, want 1492: the name is the rest of the line, spaces and all", got["PPPoE Broadband"])
	}

	name, mtu := SmallestSubinterfaceMTU(got)
	if name != "PPPoE Broadband" || mtu != 1492 {
		t.Errorf("smallest = %q, %d, want PPPoE Broadband, 1492", name, mtu)
	}
}

func TestSmallestSubinterfaceMTUIgnoresPseudoInterfaces(t *testing.T) {
	name, mtu := SmallestSubinterfaceMTU(map[string]int{
		"Loopback Pseudo-Interface 1": 4294967295,
		"Ethernet":                    1500,
	})
	if name != "Ethernet" || mtu != 1500 {
		t.Errorf("smallest = %q, %d, want Ethernet, 1500", name, mtu)
	}
}

func TestMSSFor(t *testing.T) {
	tests := []struct {
		mtu  int
		v6   bool
		want int
	}{
		{mtu: 1500, want: 1460},
		{mtu: 1492, want: 1452},
		{mtu: 1420, want: 1380},
		{mtu: 1500, v6: true, want: 1440},
		{mtu: 1280, v6: true, want: 1220},
		{mtu: 10, want: 0},
	}
	for _, tc := range tests {
		if got := MSSFor(tc.mtu, tc.v6); got != tc.want {
			t.Errorf("MSSFor(%d, v6=%v) = %d, want %d", tc.mtu, tc.v6, got, tc.want)
		}
	}
}

func TestDescribeMTUNamesTheLinksThatMatter(t *testing.T) {
	tests := map[int]string{
		1500: "ethernet",
		1492: "PPPoE",
		1480: "6in4",
		1420: "WireGuard",
		1280: "IPv6 minimum",
		9000: "jumbo",
	}
	for mtu, want := range tests {
		if got := DescribeMTU(mtu); !strings.Contains(got, want) {
			t.Errorf("DescribeMTU(%d) = %q, want one mentioning %q", mtu, got, want)
		}
	}
	if DescribeMTU(0) != "" {
		t.Errorf("an unknown MTU describes nothing, got %q", DescribeMTU(0))
	}
}

func TestSystemPathMTUOnLinux(t *testing.T) {
	cmd := &commandTable{
		paths: map[string]string{"ip": "/usr/sbin/ip"},
		outputs: map[string]string{
			"ip route get 45.83.12.9": "45.83.12.9 via 192.168.1.1 dev enp3s0 src 192.168.1.50 uid 1000\n    cache expires 594sec mtu 1492\n",
		},
	}
	reader := &SystemPathMTU{Cmd: cmd, GOOS: "linux"}

	got, err := reader.Read(context.Background(), netip.MustParseAddr("45.83.12.9"))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got.Interface != "enp3s0" || got.RouteMTU != 1492 {
		t.Errorf("reading = %+v, want enp3s0 / 1492", got)
	}
	if got.Source == "" {
		t.Error("a reading has to name the command it came from")
	}
}

func TestSystemPathMTUOnMacOS(t *testing.T) {
	cmd := &commandTable{
		paths:   map[string]string{"route": "/sbin/route"},
		outputs: map[string]string{"route -n get 1.1.1.1": macRouteGet},
	}
	reader := &SystemPathMTU{Cmd: cmd, GOOS: "darwin"}

	got, err := reader.Read(context.Background(), netip.MustParseAddr("1.1.1.1"))
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got.Interface != "en0" || got.RouteMTU != 1492 {
		t.Errorf("reading = %+v, want en0 / 1492", got)
	}
}

func TestSystemPathMTUAsksForTheRightAddressFamily(t *testing.T) {
	cmd := &commandTable{
		paths:   map[string]string{"route": "/sbin/route"},
		outputs: map[string]string{"route -n get -inet6 2606:4700:4700::1111": "  interface: en0\n        mtu: 1500\n"},
	}
	reader := &SystemPathMTU{Cmd: cmd, GOOS: "darwin"}

	if _, err := reader.Read(context.Background(), netip.MustParseAddr("2606:4700:4700::1111")); err != nil {
		t.Fatalf("Read: %v", err)
	}
}

func TestSystemPathMTUOnAnUnknownPlatform(t *testing.T) {
	reader := &SystemPathMTU{Cmd: &commandTable{}, GOOS: "plan9"}
	if _, err := reader.Read(context.Background(), netip.MustParseAddr("1.1.1.1")); err == nil {
		t.Fatal("an unsupported platform has to say so rather than inventing a number")
	}
}

// commandTable is a Commander built from a table of command lines, kept here
// rather than in fake because that package imports this one.
type commandTable struct {
	paths   map[string]string
	outputs map[string]string

	runs []string
}

func (c *commandTable) LookPath(name string) (string, error) {
	if p, ok := c.paths[name]; ok {
		return p, nil
	}
	return "", ErrNotSupported
}

func (c *commandTable) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name
	for _, a := range args {
		key += " " + a
	}
	c.runs = append(c.runs, key)
	out, ok := c.outputs[key]
	if !ok {
		return nil, ErrNotSupported
	}
	return []byte(out), nil
}
