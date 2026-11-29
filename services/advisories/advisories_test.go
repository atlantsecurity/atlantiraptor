package advisories

import (
	"strings"
	"testing"
)

func TestEmbeddedListParses(t *testing.T) {
	list, err := Fixed()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		t.Fatal("no advisories compiled in")
	}
	a, ok := Lookup(strings.ToLower(list[0].ID))
	if !ok || a.ID != list[0].ID {
		t.Fatalf("lookup by lower case id: %v %v", a, ok)
	}
}

func TestStatus(t *testing.T) {
	list, _ := Fixed()
	known := list[0]

	cases := []struct {
		name    string
		claim   Claim
		running string
		state   string
		fixedIn string
	}{
		// Compiled into this build: patched, whatever the feed says.
		{"known release", Claim{IDs: []string{known.ID}, FixedIn: "99.0.0"}, "1.0.6", StatePatched, known.FixedIn},
		{"known dev build", Claim{IDs: []string{known.ID}}, "", StatePatched, known.FixedIn},

		// Published after this build: compare with the feed's fixed_in.
		{"newer fix", Claim{IDs: []string{"CVE-2099-0001"}, FixedIn: "1.2.0"}, "1.0.6", StateVulnerable, "1.2.0"},
		{"same release", Claim{IDs: []string{"CVE-2099-0001"}, FixedIn: "1.0.6"}, "1.0.6", StatePatched, "1.0.6"},
		{"older fix", Claim{IDs: []string{"CVE-2099-0001"}, FixedIn: "1.0.2"}, "1.0.10", StatePatched, "1.0.2"},
		{"dev build", Claim{IDs: []string{"CVE-2099-0001"}, FixedIn: "1.2.0"}, "", StateVulnerable, "1.2.0"},
		{"no fixed_in", Claim{IDs: []string{"CVE-2099-0001"}}, "1.0.6", StateUnknown, ""},
		{"bad fixed_in", Claim{IDs: []string{"CVE-2099-0001"}, FixedIn: "soon"}, "1.0.6", StateUnknown, ""},
		// An advisory feed item without a CVE id but with fixed_in.
		{"no id", Claim{FixedIn: "1.2.0"}, "1.3.0", StatePatched, "1.2.0"},
	}
	for _, c := range cases {
		s, ok := statusFor(c.claim, c.running)
		if !ok {
			t.Errorf("%s: no status", c.name)
			continue
		}
		if s.State != c.state || s.FixedIn != c.fixedIn || s.Reason == "" {
			t.Errorf("%s: got %+v, want %s fixed in %q", c.name, s, c.state, c.fixedIn)
		}
	}

	if _, ok := statusFor(Claim{}, "1.0.6"); ok {
		t.Error("a message about no advisory must have no status")
	}
}

func TestParseRejects(t *testing.T) {
	for _, bad := range []string{
		"advisories:\n  - {id: A, title: T, date: 2026-01-01}\n",
		"advisories:\n  - {id: A, title: T, date: 2026-01-01, fixed_in: next}\n",
		"advisories:\n  - {id: A, title: T, date: 2026-01-01, fixed_in: 1.0.0}\n  - {id: a, title: T, date: 2026-01-01, fixed_in: 1.0.0}\n",
		"advisories:\n  - {id: A, title: T, date: 1 Jan, fixed_in: 1.0.0}\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
