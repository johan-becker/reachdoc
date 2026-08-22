package netprobe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// DNS record types reachdoc asks about.
const (
	TypeA     uint16 = 1
	TypeCNAME uint16 = 5
	TypeAAAA  uint16 = 28
)

// TypeName renders a record type for a report.
func TypeName(t uint16) string {
	switch t {
	case TypeA:
		return "A"
	case TypeCNAME:
		return "CNAME"
	case TypeAAAA:
		return "AAAA"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

// RCode is a DNS response code.
type RCode uint8

// The response codes that mean something to a self-hoster.
const (
	RCodeSuccess        RCode = 0
	RCodeFormatError    RCode = 1
	RCodeServerFailure  RCode = 2
	RCodeNameError      RCode = 3 // NXDOMAIN
	RCodeNotImplemented RCode = 4
	RCodeRefused        RCode = 5
)

func (r RCode) String() string {
	switch r {
	case RCodeSuccess:
		return "NOERROR"
	case RCodeFormatError:
		return "FORMERR"
	case RCodeServerFailure:
		return "SERVFAIL"
	case RCodeNameError:
		return "NXDOMAIN"
	case RCodeNotImplemented:
		return "NOTIMP"
	case RCodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", uint8(r))
	}
}

// Describe explains a response code in the words a report uses.
func (r RCode) Describe() string {
	switch r {
	case RCodeSuccess:
		return "the server answered normally"
	case RCodeNameError:
		return "the name does not exist"
	case RCodeServerFailure:
		return "the server failed while answering, which usually means a broken delegation or a DNSSEC validation failure"
	case RCodeRefused:
		return "the server refused to answer, which usually means it is not authoritative and not open to recursion"
	case RCodeFormatError:
		return "the server could not parse the query"
	case RCodeNotImplemented:
		return "the server does not implement this kind of query"
	default:
		return "the server answered with an unusual response code"
	}
}

// DNSRecord is one resource record from an answer section.
type DNSRecord struct {
	Name   string
	Type   uint16
	TTL    int
	Addr   netip.Addr // set for A and AAAA
	Target string     // set for CNAME
}

// DNSMessage is the part of a DNS reply reachdoc looks at.
type DNSMessage struct {
	ID            uint16
	RCode         RCode
	Truncated     bool
	Authoritative bool
	Question      string
	QType         uint16
	Answers       []DNSRecord
}

// ErrMalformedDNS is returned for a reply that cannot be parsed.
var ErrMalformedDNS = errors.New("malformed DNS message")

// CanonicalName lowercases a domain name and drops the trailing dot, so that
// names from different sources can be compared.
func CanonicalName(s string) string {
	s = strings.TrimSpace(s)
	if s == "." {
		return "."
	}
	return strings.ToLower(strings.TrimSuffix(s, "."))
}

// BuildDNSQuery encodes a standard recursive query for one name and type.
func BuildDNSQuery(id uint16, name string, qtype uint16) ([]byte, error) {
	encoded, err := encodeDNSName(name)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 12, 12+len(encoded)+4)
	binary.BigEndian.PutUint16(msg[0:2], id)
	// RD: ask the server to recurse. Everything else is zero.
	binary.BigEndian.PutUint16(msg[2:4], 0x0100)
	binary.BigEndian.PutUint16(msg[4:6], 1) // one question
	msg = append(msg, encoded...)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, 1) // class IN
	return msg, nil
}

// encodeDNSName writes a name in wire form: a length-prefixed label sequence
// terminated by a zero byte.
func encodeDNSName(name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return []byte{0}, nil
	}
	if len(name) > 253 {
		return nil, fmt.Errorf("name %q is longer than 253 bytes", truncate(name, 40))
	}
	out := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			return nil, fmt.Errorf("name %q has an empty label", truncate(name, 40))
		}
		if len(label) > 63 {
			return nil, fmt.Errorf("label %q is longer than 63 bytes", truncate(label, 40))
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0), nil
}

// maxNamePointers bounds compression-pointer following, so that a malicious or
// broken reply cannot spin here forever.
const maxNamePointers = 32

// parseDNSName reads a possibly compressed name and returns it along with the
// offset just past the name in the message (not past whatever it pointed at).
func parseDNSName(buf []byte, off int) (string, int, error) {
	var sb strings.Builder
	next := off
	jumped := false
	pointers := 0

	for {
		if off < 0 || off >= len(buf) {
			return "", 0, ErrMalformedDNS
		}
		length := int(buf[off])
		switch {
		case length == 0:
			off++
			if !jumped {
				next = off
			}
			if sb.Len() == 0 {
				return ".", next, nil
			}
			return CanonicalName(sb.String()), next, nil
		case length&0xC0 == 0xC0:
			if off+1 >= len(buf) {
				return "", 0, ErrMalformedDNS
			}
			target := int(binary.BigEndian.Uint16(buf[off:off+2]) & 0x3FFF)
			if !jumped {
				next = off + 2
				jumped = true
			}
			pointers++
			if pointers > maxNamePointers {
				return "", 0, fmt.Errorf("%w: compression pointer loop", ErrMalformedDNS)
			}
			if target >= off {
				// A pointer must point backwards; anything else is a loop.
				return "", 0, fmt.Errorf("%w: forward compression pointer", ErrMalformedDNS)
			}
			off = target
		case length&0xC0 != 0:
			return "", 0, ErrMalformedDNS
		default:
			off++
			if off+length > len(buf) {
				return "", 0, ErrMalformedDNS
			}
			sb.Write(buf[off : off+length])
			sb.WriteByte('.')
			off += length
		}
	}
}

// ParseDNSMessage reads a reply. Only the header, the first question and the
// answer section are interpreted: reachdoc has no use for the rest.
func ParseDNSMessage(buf []byte) (*DNSMessage, error) {
	if len(buf) < 12 {
		return nil, fmt.Errorf("%w: %d bytes is shorter than a header", ErrMalformedDNS, len(buf))
	}
	flags := binary.BigEndian.Uint16(buf[2:4])
	msg := &DNSMessage{
		ID:            binary.BigEndian.Uint16(buf[0:2]),
		RCode:         RCode(flags & 0x000F),
		Truncated:     flags&0x0200 != 0,
		Authoritative: flags&0x0400 != 0,
	}
	questions := int(binary.BigEndian.Uint16(buf[4:6]))
	answers := int(binary.BigEndian.Uint16(buf[6:8]))

	off := 12
	for i := 0; i < questions; i++ {
		name, next, err := parseDNSName(buf, off)
		if err != nil {
			return nil, err
		}
		off = next
		if off+4 > len(buf) {
			return nil, ErrMalformedDNS
		}
		if i == 0 {
			msg.Question = name
			msg.QType = binary.BigEndian.Uint16(buf[off : off+2])
		}
		off += 4
	}

	for i := 0; i < answers; i++ {
		name, next, err := parseDNSName(buf, off)
		if err != nil {
			return nil, err
		}
		off = next
		if off+10 > len(buf) {
			return nil, ErrMalformedDNS
		}
		rec := DNSRecord{
			Name: name,
			Type: binary.BigEndian.Uint16(buf[off : off+2]),
			TTL:  int(int32(binary.BigEndian.Uint32(buf[off+4 : off+8]))),
		}
		rdLength := int(binary.BigEndian.Uint16(buf[off+8 : off+10]))
		off += 10
		if off+rdLength > len(buf) {
			return nil, ErrMalformedDNS
		}
		switch rec.Type {
		case TypeA:
			if rdLength != 4 {
				return nil, fmt.Errorf("%w: an A record with %d bytes of data", ErrMalformedDNS, rdLength)
			}
			addr, _ := netip.AddrFromSlice(buf[off : off+4])
			rec.Addr = addr
		case TypeAAAA:
			if rdLength != 16 {
				return nil, fmt.Errorf("%w: an AAAA record with %d bytes of data", ErrMalformedDNS, rdLength)
			}
			addr, _ := netip.AddrFromSlice(buf[off : off+16])
			rec.Addr = addr.Unmap()
		case TypeCNAME:
			target, _, err := parseDNSName(buf, off)
			if err != nil {
				return nil, err
			}
			rec.Target = target
		}
		off += rdLength
		msg.Answers = append(msg.Answers, rec)
	}
	return msg, nil
}
