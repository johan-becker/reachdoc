package netprobe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// answerFor builds a responder that answers each question type from a table
// and echoes the query's transaction id, as a real server does.
func answerFor(table map[uint16][]DNSRecord) func(string, []byte) []byte {
	return responder(table, flagsAnswer)
}

func responder(table map[uint16][]DNSRecord, flags uint16) func(string, []byte) []byte {
	return func(_ string, query []byte) []byte {
		msg, err := ParseDNSMessage(query)
		if err != nil {
			panic(err)
		}
		return dnsReply(msg.ID, flags, msg.Question, msg.QType, table[msg.QType])
	}
}

func wireResolver(respond func(string, []byte) []byte) (*WireResolver, *scriptedDNS) {
	dialer := &scriptedDNS{respond: respond}
	return &WireResolver{Dialer: dialer, Server: "1.1.1.1:53", Timeout: time.Second}, dialer
}

func TestWireResolverLookupIPReportsTTL(t *testing.T) {
	r, dialer := wireResolver(answerFor(map[uint16][]DNSRecord{
		TypeA: {
			{Name: "media.example.com", Type: TypeA, TTL: 86400, Addr: netip.MustParseAddr("45.83.12.9")},
			{Name: "media.example.com", Type: TypeA, TTL: 86400, Addr: netip.MustParseAddr("45.83.12.10")},
		},
	}))

	got, err := r.LookupIP(context.Background(), "ip4", "media.example.com")
	if err != nil {
		t.Fatalf("LookupIP: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("records = %+v", got)
	}
	// The TTL is the whole reason reachdoc speaks DNS itself.
	if got[0].TTL != 86400 || got[0].Addr.String() != "45.83.12.9" {
		t.Errorf("record 0 = %+v", got[0])
	}
	if networks := dialer.usedNetworks(); len(networks) != 1 || networks[0] != "udp" {
		t.Errorf("networks = %v, want a single UDP exchange", networks)
	}
	if r.Name() != "1.1.1.1:53" {
		t.Errorf("Name() = %q", r.Name())
	}
}

func TestWireResolverLookupIPAsksBothFamiliesForIP(t *testing.T) {
	r, dialer := wireResolver(answerFor(map[uint16][]DNSRecord{
		TypeA:    {{Name: "h", Type: TypeA, TTL: 60, Addr: netip.MustParseAddr("45.83.12.9")}},
		TypeAAAA: {{Name: "h", Type: TypeAAAA, TTL: 60, Addr: netip.MustParseAddr("2a02:8071:3d1:1a00::50")}},
	}))

	got, err := r.LookupIP(context.Background(), "ip", "media.example.com")
	if err != nil {
		t.Fatalf("LookupIP: %v", err)
	}
	if len(got) != 2 || dialer.exchanges() != 2 {
		t.Fatalf("records = %+v after %d exchanges", got, dialer.exchanges())
	}
}

func TestWireResolverRetriesOverTCPWhenTruncated(t *testing.T) {
	records := []DNSRecord{{Name: "media.example.com", Type: TypeA, TTL: 30, Addr: netip.MustParseAddr("45.83.12.9")}}
	dialer := &scriptedDNS{}
	dialer.respond = func(network string, query []byte) []byte {
		msg, err := ParseDNSMessage(query)
		if err != nil {
			panic(err)
		}
		flags := flagsTruncated
		if network == "tcp" {
			flags = flagsAnswer
		}
		return dnsReply(msg.ID, flags, msg.Question, msg.QType, records)
	}
	r := &WireResolver{Dialer: dialer, Server: "1.1.1.1:53", Timeout: time.Second}

	got, err := r.LookupIP(context.Background(), "ip4", "media.example.com")
	if err != nil {
		t.Fatalf("LookupIP: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("records = %+v", got)
	}
	if networks := dialer.usedNetworks(); len(networks) != 2 || networks[0] != "udp" || networks[1] != "tcp" {
		t.Errorf("networks = %v, want a UDP attempt followed by a TCP retry", networks)
	}
}

func TestWireResolverRejectsAMismatchedTransactionID(t *testing.T) {
	r, _ := wireResolver(func(_ string, query []byte) []byte {
		msg, _ := ParseDNSMessage(query)
		return dnsReply(msg.ID+1, flagsAnswer, msg.Question, msg.QType, nil)
	})

	_, err := r.LookupIP(context.Background(), "ip4", "media.example.com")
	if err == nil || !strings.Contains(err.Error(), "transaction id") {
		t.Fatalf("err = %v, want the mismatched id to be rejected", err)
	}
}

func TestWireResolverNXDomainIsNotFound(t *testing.T) {
	r, _ := wireResolver(responder(nil, flagsNXDomain))

	_, err := r.LookupIP(context.Background(), "ip4", "nope.example.com")
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		t.Fatalf("err = %v, want a not-found DNS error", err)
	}
}

func TestWireResolverServerFailureIsReportedByName(t *testing.T) {
	r, _ := wireResolver(responder(nil, flagsServFail))

	_, err := r.LookupIP(context.Background(), "ip4", "media.example.com")
	if err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Fatalf("err = %v, want SERVFAIL to be named", err)
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		t.Error("SERVFAIL must not be reported as a missing name")
	}
}

func TestWireResolverFollowsACNAMEChain(t *testing.T) {
	chain := map[string]string{
		"media.example.com":                 "media.example.com.cdn.example.net",
		"media.example.com.cdn.example.net": "edge-7.cdn.example.net",
	}
	r, dialer := wireResolver(func(_ string, query []byte) []byte {
		msg, _ := ParseDNSMessage(query)
		target, ok := chain[msg.Question]
		if !ok {
			return dnsReply(msg.ID, flagsAnswer, msg.Question, msg.QType, nil)
		}
		return dnsReply(msg.ID, flagsAnswer, msg.Question, msg.QType, []DNSRecord{
			{Name: msg.Question, Type: TypeCNAME, TTL: 900, Target: target},
		})
	})

	got, err := r.LookupCNAME(context.Background(), "Media.Example.com.")
	if err != nil {
		t.Fatalf("LookupCNAME: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("chain = %+v", got)
	}
	if got[0].Name != "media.example.com" || got[0].Target != "media.example.com.cdn.example.net" || got[0].TTL != 900 {
		t.Errorf("link 0 = %+v", got[0])
	}
	if got[1].Target != "edge-7.cdn.example.net" {
		t.Errorf("link 1 = %+v", got[1])
	}
	if dialer.exchanges() != 3 {
		t.Errorf("exchanges = %d, want one per link plus the terminating query", dialer.exchanges())
	}
}

func TestWireResolverStopsOnACNAMELoop(t *testing.T) {
	r, _ := wireResolver(func(_ string, query []byte) []byte {
		msg, _ := ParseDNSMessage(query)
		target := "b.example.com"
		if msg.Question == "b.example.com" {
			target = "a.example.com"
		}
		return dnsReply(msg.ID, flagsAnswer, msg.Question, msg.QType, []DNSRecord{
			{Name: msg.Question, Type: TypeCNAME, TTL: 60, Target: target},
		})
	})

	chain, err := r.LookupCNAME(context.Background(), "a.example.com")
	if err == nil || !strings.Contains(err.Error(), "loops") {
		t.Fatalf("err = %v, want the loop to be reported", err)
	}
	if len(chain) == 0 {
		t.Error("the partial chain should still be returned so the report can show it")
	}
}

func TestWireResolverDanglingCNAMEKeepsTheChain(t *testing.T) {
	r, _ := wireResolver(func(_ string, query []byte) []byte {
		msg, _ := ParseDNSMessage(query)
		if msg.Question == "media.example.com" {
			return dnsReply(msg.ID, flagsAnswer, msg.Question, msg.QType, []DNSRecord{
				{Name: msg.Question, Type: TypeCNAME, TTL: 60, Target: "gone.example.net"},
			})
		}
		return dnsReply(msg.ID, flagsNXDomain, msg.Question, msg.QType, nil)
	})

	chain, err := r.LookupCNAME(context.Background(), "media.example.com")
	if err != nil {
		t.Fatalf("LookupCNAME: %v", err)
	}
	if len(chain) != 1 || chain[0].Target != "gone.example.net" {
		t.Fatalf("chain = %+v", chain)
	}
}

func TestWireResolverWithoutAServerIsNotSupported(t *testing.T) {
	r := &WireResolver{}
	if _, err := r.LookupIP(context.Background(), "ip4", "media.example.com"); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("err = %v, want ErrNotSupported", err)
	}
	if r.Name() != "unconfigured" {
		t.Errorf("Name() = %q", r.Name())
	}
}

func TestWireResolverSurfacesDialErrors(t *testing.T) {
	dialer := &scriptedDNS{dialErr: errors.New("network is unreachable")}
	r := &WireResolver{Dialer: dialer, Server: "1.1.1.1:53", Timeout: time.Second}

	_, err := r.LookupIP(context.Background(), "ip4", "media.example.com")
	if err == nil || !strings.Contains(err.Error(), "network is unreachable") {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(err.Error(), "1.1.1.1:53") {
		t.Errorf("err = %v, want the server to be named", err)
	}
}

func TestSystemResolverName(t *testing.T) {
	if got := (SystemResolver{}).Name(); got != "system" {
		t.Errorf("Name() = %q", got)
	}
}
