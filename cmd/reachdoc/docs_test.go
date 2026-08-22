package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/johan-becker/reachdoc/internal/checks"
)

// A feature nobody can find is a feature nobody has. These tests hold the two
// places a user looks -- the built-in help and the README -- against the
// program itself, so that a flag or a check added later cannot ship
// undocumented.

// flagLine matches the name flag.PrintDefaults gives each flag, which is the
// only place the complete list of flags exists at run time.
var flagLine = regexp.MustCompile(`(?m)^  -([a-zA-Z][a-zA-Z0-9-]*)`)

func helpText(t *testing.T) string {
	t.Helper()
	var out, errOut strings.Builder
	if code := run([]string{"--help"}, &out, &errOut, fakeEnv(nil)); code != 0 {
		t.Fatalf("--help exit = %d", code)
	}
	return errOut.String()
}

func readme(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatalf("reading the README: %v", err)
	}
	return string(body)
}

func flagNames(t *testing.T, help string) []string {
	t.Helper()
	matches := flagLine.FindAllStringSubmatch(help, -1)
	if len(matches) == 0 {
		t.Fatalf("no flags found in the help:\n%s", help)
	}
	names := make([]string, 0, len(matches))
	for _, m := range matches {
		names = append(names, m[1])
	}
	return names
}

func TestEveryFlagIsDocumentedInTheREADME(t *testing.T) {
	body := readme(t)
	for _, name := range flagNames(t, helpText(t)) {
		// The README writes flags as code spans, with the argument's
		// placeholder after the name where there is one.
		if !strings.Contains(body, "`--"+name) {
			t.Errorf("--%s is a flag reachdoc accepts and the README never mentions it", name)
		}
	}
}

func TestEveryCheckIsDiscoverableFromTheHelpAndTheREADME(t *testing.T) {
	help := helpText(t)
	body := readme(t)
	for _, c := range checks.Chain() {
		if !strings.Contains(help, c.ID()) {
			t.Errorf("check %q is in the chain and not in --help, so nobody can find it or pass it to --explain", c.ID())
		}
		if !strings.Contains(help, c.Title()) {
			t.Errorf("check %q prints the title %q, which --help does not show", c.ID(), c.Title())
		}
		if !strings.Contains(body, "`"+c.ID()+"`") {
			t.Errorf("check %q is in the chain and the README never names its id", c.ID())
		}
	}
}

// The help lists the chain because it is generated from the chain. If that ever
// becomes a hand-written list, this fails the moment the two disagree.
func TestHelpListsTheChainInOrder(t *testing.T) {
	help := helpText(t)
	at := 0
	for _, c := range checks.Chain() {
		i := strings.Index(help[at:], c.ID())
		if i < 0 {
			t.Fatalf("check %q is missing from the help after position %d", c.ID(), at)
		}
		at += i + len(c.ID())
	}
}
