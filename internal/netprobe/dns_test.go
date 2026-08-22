package netprobe

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestBuildDNSQuery(t *testing.T) {
	got, err := BuildDNSQuery(0xBEEF, "media.example.com.", TypeAAAA)
	if err != nil {
		t.Fatalf("BuildDNSQuery: %v", err)
	}
	want := "beef" + // transaction id
		"0100" + // recursion desired
		"0001" + "0000" + "0000" + "0000" + // one question, no records
		"056d65646961" + "076578616d706c65" + "03636f6d" + "00" + // media.example.com
		"001c" + "0001" // AAAA, IN
	if hex.EncodeToString(got) != want {
		t.Errorf("query = %s\nwant     %s", hex.EncodeToString(got), want)
	}
}

func TestEncodeDNSNameRejectsNonsense(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{"empty label", "media..example.com"},
		{"label longer than 63 bytes", strings.Repeat("a", 64) + ".example.com"},
		{"name longer than 253 bytes", strings.Repeat("a.", 200) + "example.com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := encodeDNSName(tc.in); err == nil {
				t.Fatalf("encodeDNSName(%q) accepted an invalid name", truncate(tc.in, 30))
			}
		})
	}
	if got, err := encodeDNSName("."); err != nil || len(got) != 1 || got[0] != 0 {
		t.Errorf("encodeDNSName(\".\") = %v, %v", got, err)
	}
}

// TestParseDNSMessageRealBytes parses a reply captured in the shape a real
// server sends: the answer names are compression pointers, and the second
// answer's name points into the first answer's RDATA.
func TestParseDNSMessageRealBytes(t *testing.T) {
	raw, err := hex.DecodeString(
		"1234" + "8180" + "0001" + "0002" + "0000" + "0000" +
			"03777777" + "076578616d706c65" + "03636f6d" + "00" + "0001" + "0001" +
			"c00c" + "0005" + "0001" + "0000012c" + "0007" + "04686f7374" + "c010" +
			"c02d" + "0001" + "0001" + "0000003c" + "0004" + "2d530c09")
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}

	msg, err := ParseDNSMessage(raw)
	if err != nil {
		t.Fatalf("ParseDNSMessage: %v", err)
	}
	if msg.ID != 0x1234 || msg.RCode != RCodeSuccess || msg.Truncated {
		t.Errorf("header = %+v", msg)
	}
	if msg.Question != "www.example.com" || msg.QType != TypeA {
		t.Errorf("question = %q type %d", msg.Question, msg.QType)
	}
	if len(msg.Answers) != 2 {
		t.Fatalf("answers = %+v", msg.Answers)
	}
	if got := msg.Answers[0]; got.Name != "www.example.com" || got.Type != TypeCNAME || got.Target != "host.example.com" || got.TTL != 300 {
		t.Errorf("answer 0 = %+v", got)
	}
	if got := msg.Answers[1]; got.Name != "host.example.com" || got.Type != TypeA || got.Addr.String() != "45.83.12.9" || got.TTL != 60 {
		t.Errorf("answer 1 = %+v", got)
	}
}

func TestParseDNSMessageAAAAAndFlags(t *testing.T) {
	raw := dnsReply(1, flagsTruncated, "media.example.com", TypeAAAA, []DNSRecord{
		{Name: "media.example.com", Type: TypeAAAA, TTL: 3600, Addr: netip.MustParseAddr("2a02:8071:3d1:1a00::50")},
	})

	msg, err := ParseDNSMessage(raw)
	if err != nil {
		t.Fatalf("ParseDNSMessage: %v", err)
	}
	if !msg.Truncated {
		t.Error("the truncation bit was not read")
	}
	if len(msg.Answers) != 1 || msg.Answers[0].Addr.String() != "2a02:8071:3d1:1a00::50" || msg.Answers[0].TTL != 3600 {
		t.Errorf("answers = %+v", msg.Answers)
	}
}

func TestParseDNSMessageNXDomain(t *testing.T) {
	msg, err := ParseDNSMessage(dnsReply(7, flagsNXDomain, "nope.example.com", TypeA, nil))
	if err != nil {
		t.Fatalf("ParseDNSMessage: %v", err)
	}
	if msg.RCode != RCodeNameError {
		t.Fatalf("rcode = %s", msg.RCode)
	}
	if !strings.Contains(msg.RCode.Describe(), "does not exist") {
		t.Errorf("describe = %q", msg.RCode.Describe())
	}
}

func TestParseDNSMessageRejectsMalformed(t *testing.T) {
	tests := []struct {
		name string
		hex  string
	}{
		{"shorter than a header", "1234818000"},
		{"answer count larger than the data", "1234818000010005000000000000010001"},
		{"an A record with the wrong data length", "1234" + "8180" + "0001" + "0001" + "0000" + "0000" +
			"0161" + "00" + "0001" + "0001" +
			"c00c" + "0001" + "0001" + "0000003c" + "0010" + "2d530c09"},
		{"a forward compression pointer", "1234" + "8180" + "0001" + "0000" + "0000" + "0000" + "c020" + "0001" + "0001"},
		{"a pointer to itself", "1234" + "8180" + "0001" + "0000" + "0000" + "0000" + "c00c" + "0001" + "0001"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := hex.DecodeString(tc.hex)
			if err != nil {
				t.Fatalf("fixture: %v", err)
			}
			if _, err := ParseDNSMessage(raw); err == nil {
				t.Fatal("a malformed message was accepted")
			} else if !errors.Is(err, ErrMalformedDNS) {
				t.Errorf("error = %v, want it to wrap ErrMalformedDNS", err)
			}
		})
	}
}

func TestCanonicalName(t *testing.T) {
	tests := map[string]string{
		"Media.Example.COM.": "media.example.com",
		"media.example.com":  "media.example.com",
		" example.com. ":     "example.com",
		".":                  ".",
	}
	for in, want := range tests {
		if got := CanonicalName(in); got != want {
			t.Errorf("CanonicalName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTypeName(t *testing.T) {
	for typ, want := range map[uint16]string{TypeA: "A", TypeAAAA: "AAAA", TypeCNAME: "CNAME", 99: "TYPE99"} {
		if got := TypeName(typ); got != want {
			t.Errorf("TypeName(%d) = %q, want %q", typ, got, want)
		}
	}
}
