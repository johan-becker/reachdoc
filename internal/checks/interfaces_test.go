package checks

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/johan-becker/reachdoc/internal/netprobe"
	"github.com/johan-becker/reachdoc/internal/netprobe/fake"
)

func TestHostInterfacesClassifiesAddresses(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Interfaces = lanInterfaces()

	got := runHostInterfaces(context.Background(), env)

	wantStatus(t, got, StatusPass)
	// Loopback is excluded, the down interface contributes nothing usable, and
	// the link-local address is reported but is not a LAN address.
	wantAddrs := []string{"192.168.1.50", "2a02:8071:3d1:1a00::50"}
	if got := addrStrings(env.State.LANAddrs); !reflect.DeepEqual(got, wantAddrs) {
		t.Errorf("LANAddrs = %v, want %v", got, wantAddrs)
	}
	if got := addrStrings(env.State.GlobalV6); !reflect.DeepEqual(got, []string{"2a02:8071:3d1:1a00::50"}) {
		t.Errorf("GlobalV6 = %v", got)
	}
	if got, want := got.Facts["link_local_addresses"], []string{"fe80::1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("link_local_addresses = %v, want %v", got, want)
	}
	wantMentions(t, got, "192.168.1.50", "2a02:8071:3d1:1a00::50")
}

func TestHostInterfacesPutsIPv4First(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Interfaces = &fake.Interfaces{List: []netprobe.Interface{
		fake.Iface("eth0", true, false, "2a02:8071:3d1:1a00::50/64", "10.9.0.4/16"),
	}}

	runHostInterfaces(context.Background(), env)

	if got := addrStrings(env.State.LANAddrs); !reflect.DeepEqual(got, []string{"10.9.0.4", "2a02:8071:3d1:1a00::50"}) {
		t.Fatalf("LANAddrs = %v, want IPv4 first", got)
	}
}

func TestHostInterfacesLinkLocalOnlyFails(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Interfaces = &fake.Interfaces{List: []netprobe.Interface{
		fake.Iface("lo", true, true, "127.0.0.1/8"),
		fake.Iface("eth0", true, false, "169.254.7.9/16", "fe80::7/64"),
	}}

	got := runHostInterfaces(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "link-local", "dhcp")
	if len(env.State.LANAddrs) != 0 {
		t.Errorf("LANAddrs = %v, want none", env.State.LANAddrs)
	}
}

func TestHostInterfacesNoUsableAddressFails(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Interfaces = &fake.Interfaces{List: []netprobe.Interface{
		fake.Iface("lo", true, true, "127.0.0.1/8"),
		fake.Iface("eth0", false, false, "192.168.1.50/24"),
	}}

	got := runHostInterfaces(context.Background(), env)

	wantStatus(t, got, StatusFail)
	wantMentions(t, got, "eth0 is down")
}

func TestHostInterfacesPublicIPv4IsCalledOut(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Interfaces = &fake.Interfaces{List: []netprobe.Interface{
		fake.Iface("eth0", true, false, "45.83.12.9/24"),
	}}

	got := runHostInterfaces(context.Background(), env)

	wantStatus(t, got, StatusPass)
	// A host holding a public address has no home router in front of it, and
	// telling people that saves them from hunting for a port forward.
	wantMentions(t, got, "no home router", "port forwarding does not apply")
}

func TestHostInterfacesCGNATAddressCountsAsLAN(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Interfaces = &fake.Interfaces{List: []netprobe.Interface{
		fake.Iface("wan0", true, false, "100.72.4.9/10"),
	}}

	got := runHostInterfaces(context.Background(), env)

	wantStatus(t, got, StatusPass)
	if got := addrStrings(env.State.LANAddrs); !reflect.DeepEqual(got, []string{"100.72.4.9"}) {
		t.Fatalf("LANAddrs = %v", got)
	}
	wantMentions(t, got, "carrier-grade nat")
}

func TestHostInterfacesEnumerationErrorWarns(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")
	env.Interfaces = &fake.Interfaces{Err: errors.New("route ioctl failed")}

	got := runHostInterfaces(context.Background(), env)

	wantStatus(t, got, StatusWarn)
	if got.Err != "route ioctl failed" {
		t.Errorf("err = %q", got.Err)
	}
}

func TestHostInterfacesWithoutListerWarns(t *testing.T) {
	env := testEnv(t, "http://media.example.com:8096")

	wantStatus(t, runHostInterfaces(context.Background(), env), StatusWarn)
}
