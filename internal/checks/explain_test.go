package checks

import (
	"strings"
	"testing"
)

// A check with no explanation is a check nobody can be taught, so this is the
// test that keeps --explain honest as the chain grows.
func TestEveryCheckInTheChainCanBeExplained(t *testing.T) {
	for _, c := range Chain() {
		if _, ok := Explain(c.ID()); !ok {
			t.Errorf("check %q (%s) has no explanation", c.ID(), c.Title())
		}
	}
}

func TestNoExplanationDescribesACheckThatIsGone(t *testing.T) {
	inChain := map[string]bool{}
	for _, c := range Chain() {
		inChain[c.ID()] = true
	}
	for id := range explanations {
		if !inChain[id] {
			t.Errorf("there is an explanation for %q, which is not in the chain", id)
		}
	}
}

func TestExplanationsAreSubstantialAndSelfConsistent(t *testing.T) {
	titles := map[string]string{}
	for _, c := range Chain() {
		titles[c.ID()] = c.Title()
	}
	for _, c := range Chain() {
		e, ok := Explain(c.ID())
		if !ok {
			continue
		}
		t.Run(c.ID(), func(t *testing.T) {
			if e.ID != c.ID() {
				t.Errorf("id = %q, want %q", e.ID, c.ID())
			}
			if e.Title != titles[c.ID()] {
				t.Errorf("title = %q, want the check's own title %q", e.Title, titles[c.ID()])
			}
			if words := len(strings.Fields(e.Text)); words < 90 {
				t.Errorf("the explanation is %d words; --explain exists to say more than the report does", words)
			}
			if strings.Count(e.Text, "\n\n") < 1 {
				t.Error("the explanation is one block of text with no paragraphs")
			}
			for _, line := range strings.Split(e.Text, "\n") {
				if len(line) > 100 {
					t.Errorf("line is %d columns before wrapping: %q", len(line), line)
				}
			}
		})
	}
}

func TestExplainIsForgivingAboutTheIDGiven(t *testing.T) {
	for _, id := range []string{"path_mtu", "PATH_MTU", "  path_mtu  "} {
		if _, ok := Explain(id); !ok {
			t.Errorf("Explain(%q) found nothing", id)
		}
	}
	if _, ok := Explain("mtu"); ok {
		t.Error("a partial id must not resolve; the error message lists the real ones")
	}
}

func TestExplainIDsAreInChainOrder(t *testing.T) {
	ids := ExplainIDs()
	chain := Chain()
	if len(ids) != len(chain) {
		t.Fatalf("ExplainIDs returned %d ids, want %d", len(ids), len(chain))
	}
	for i, c := range chain {
		if ids[i] != c.ID() {
			t.Errorf("id %d = %q, want %q", i, ids[i], c.ID())
		}
	}
}

// The explanations carry the specific numbers and names a reader would search
// for. Losing them to a rewrite would leave the text true and useless.
func TestExplanationsKeepTheDetailsWorthSearchingFor(t *testing.T) {
	tests := map[string][]string{
		"local_listener": {"127.0.0.1", "0.0.0.0", "/proc/net/tcp"},
		"nat":            {"100.64.0.0/10", "RFC 6598", "bridge mode"},
		"path_mtu":       {"1492", "1420", "fragmentation needed", "MSS clamp"},
		"local_firewall": {"REJECT", "DROP", "user chain"},
		"ipv6_firewall":  {"ip6tables", "AAAA"},
		"proxied_dns":    {"522", "origin"},
		"tls":            {"21 days", "intermediate"},
		"dual_stack":     {"AAAA", "carrier-grade NAT"},
		"port_mapping":   {"UPnP", "NAT-PMP", "RFC 6887"},
		"hairpin_nat":    {"NAT loopback", "mobile data"},
	}
	for id, needles := range tests {
		e, ok := Explain(id)
		if !ok {
			t.Errorf("no explanation for %q", id)
			continue
		}
		// The stored text carries its own line breaks; the terminal re-flows
		// it. Assert on the words, not on where the lines happen to end.
		flowed := strings.Join(strings.Fields(e.Text), " ")
		for _, needle := range needles {
			if !strings.Contains(flowed, needle) {
				t.Errorf("the %s explanation no longer mentions %q", id, needle)
			}
		}
	}
}
