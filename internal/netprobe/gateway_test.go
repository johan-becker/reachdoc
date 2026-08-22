package netprobe

import (
	"context"
	"testing"
)

const procNetRoute = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
enp3s0	00000000	0101A8C0	0003	0	0	100	00000000	0	0	0
enp3s0	0001A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
docker0	000011AC	00000000	0001	0	0	0	0000FFFF	0	0	0
wg0	00000000	00000000	0001	0	0	1000	00000000	0	0	0
`

func TestParseProcNetRoute(t *testing.T) {
	got, err := ParseProcNetRoute([]byte(procNetRoute))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %v, want exactly the one default route that has RTF_GATEWAY set", got)
	}
	if got[0].Addr.String() != "192.168.1.1" {
		t.Errorf("gateway = %s, want 192.168.1.1", got[0].Addr)
	}
	if got[0].Interface != "enp3s0" {
		t.Errorf("interface = %s, want enp3s0", got[0].Interface)
	}
}

const ipRouteDefault = `default via fe80::1 dev enp3s0 proto ra metric 1024 pref medium
`

func TestParseIPRouteDefault(t *testing.T) {
	got, err := ParseIPRouteDefault([]byte(ipRouteDefault))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0].Addr.String() != "fe80::1" || got[0].Interface != "enp3s0" {
		t.Fatalf("got %v, want fe80::1 on enp3s0", got)
	}
}

const netstatRoutesBSD = `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
127                127.0.0.1          UCS                   lo0
192.168.1          link#12            UCS                   en0
224.0.0/4          link#12            UmCS                  en0

Internet6:
Destination                             Gateway                         Flags         Netif Expire
default                                 fe80::1%en0                     UGcg            en0
::1                                     ::1                             UHL             lo0
`

func TestParseNetstatRoutesBSD(t *testing.T) {
	got, err := ParseNetstatRoutesBSD([]byte(netstatRoutesBSD))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %v, want the IPv4 and IPv6 default routes", got)
	}
	if got[0].Addr.String() != "192.168.1.1" || got[0].Interface != "en0" {
		t.Errorf("ipv4 gateway = %+v", got[0])
	}
	if got[1].Addr.String() != "fe80::1" {
		t.Errorf("ipv6 gateway = %s, want the zone stripped", got[1].Addr)
	}
	if got[1].Interface != "en0" {
		t.Errorf("ipv6 interface = %q, want en0", got[1].Interface)
	}
}

const windowsRoutePrint = `
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.50     35
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
===========================================================================

IPv6 Route Table
===========================================================================
Active Routes:
 If Metric Network Destination      Gateway
  8    281 ::/0                     fe80::1
  1    331 ::1/128                  On-link
===========================================================================
`

func TestParseWindowsRoutePrint(t *testing.T) {
	got, err := ParseWindowsRoutePrint([]byte(windowsRoutePrint))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %v, want both default routes", got)
	}
	if got[0].Addr.String() != "192.168.1.1" {
		t.Errorf("ipv4 gateway = %s", got[0].Addr)
	}
	if got[1].Addr.String() != "fe80::1" {
		t.Errorf("ipv6 gateway = %s", got[1].Addr)
	}
}

func TestSystemGatewaysLinux(t *testing.T) {
	files := fileMap{"/proc/net/route": []byte(procNetRoute)}
	cmd := &stubCommander{
		paths: map[string]string{"ip": "/usr/sbin/ip"},
		out:   map[string][]byte{"ip -6 route show default": []byte(ipRouteDefault)},
	}
	g := &SystemGateways{GOOS: "linux", ReadFile: files.read, Cmd: cmd}
	got, err := g.DefaultGateways(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %v, want the IPv4 default route and the IPv6 one", got)
	}
}

func TestSystemGatewaysDeduplicates(t *testing.T) {
	files := fileMap{"/proc/net/route": []byte(procNetRoute + procNetRoute)}
	g := &SystemGateways{GOOS: "linux", ReadFile: files.read}
	got, err := g.DefaultGateways(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %v, want duplicates collapsed", got)
	}
}

func TestSystemGatewaysBSD(t *testing.T) {
	cmd := &stubCommander{
		paths: map[string]string{"netstat": "/usr/sbin/netstat"},
		out:   map[string][]byte{"netstat -rn": []byte(netstatRoutesBSD)},
	}
	g := &SystemGateways{GOOS: "darwin", Cmd: cmd, ReadFile: fileMap{}.read}
	got, err := g.DefaultGateways(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %v, want two default routes", got)
	}
}

func TestSystemGatewaysNoCommander(t *testing.T) {
	g := &SystemGateways{GOOS: "darwin", ReadFile: fileMap{}.read}
	if _, err := g.DefaultGateways(context.Background()); err == nil {
		t.Fatal("expected an error when no route source is available")
	}
}
