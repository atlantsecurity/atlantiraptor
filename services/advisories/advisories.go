// Package advisories knows which Atlantiraptor security advisories the
// running binary is patched against.
//
// advisories.yaml (the source of the security advisories page and its
// RSS feed) is compiled into every build. An entry is only added
// together with, or after, its fix, so every advisory in the embedded
// list is fixed in this build. An advisory published after this build
// was made is not in the list: then the "fixed in" release the feed
// names is compared with the release version of this build.
package advisories

import (
	_ "embed"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
	"www.velocidex.com/golang/velociraptor/config"
)

//go:embed advisories.yaml
var embedded []byte

// DataFile is advisories.yaml relative to the repository root (the
// documentation site generator reads it from there).
const DataFile = "services/advisories/advisories.yaml"

type Advisory struct {
	ID            string  `yaml:"id" json:"id"`
	Title         string  `yaml:"title" json:"title"`
	Date          string  `yaml:"date" json:"date"`
	Severity      string  `yaml:"severity" json:"severity,omitempty"`
	Score         float64 `yaml:"score" json:"score,omitempty"`
	FixedIn       string  `yaml:"fixed_in" json:"fixed_in"`
	UpstreamFixed string  `yaml:"upstream_fixed" json:"upstream_fixed,omitempty"`
	Summary       string  `yaml:"summary" json:"summary,omitempty"`
}

// Parse reads and checks advisories.yaml.
func Parse(data []byte) ([]Advisory, error) {
	var file struct {
		Advisories []Advisory `yaml:"advisories"`
	}
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("%s: %w", DataFile, err)
	}
	seen := make(map[string]bool)
	for _, a := range file.Advisories {
		if a.ID == "" || a.Title == "" || a.FixedIn == "" {
			return nil, fmt.Errorf("%s: %q needs id, title and fixed_in", DataFile, a.ID)
		}
		if _, ok := parseVersion(a.FixedIn); !ok {
			return nil, fmt.Errorf("%s: %s: fixed_in must be a release number x.y.z", DataFile, a.ID)
		}
		key := strings.ToUpper(a.ID)
		if seen[key] {
			return nil, fmt.Errorf("%s: duplicate id %q", DataFile, a.ID)
		}
		seen[key] = true
		if _, err := time.Parse("2006-01-02", a.Date); err != nil {
			return nil, fmt.Errorf("%s: %s: date must be YYYY-MM-DD", DataFile, a.ID)
		}
	}
	return file.Advisories, nil
}

var (
	loadOnce sync.Once
	list     []Advisory
	byID     map[string]*Advisory
	loadErr  error
)

func load() {
	loadOnce.Do(func() {
		list, loadErr = Parse(embedded)
		byID = make(map[string]*Advisory, len(list))
		for i := range list {
			byID[strings.ToUpper(list[i].ID)] = &list[i]
		}
	})
}

// Fixed returns the advisories this build is patched against, newest
// first (the order of advisories.yaml).
func Fixed() ([]Advisory, error) {
	load()
	return list, loadErr
}

// Lookup finds an advisory of this build by its id (a CVE id).
func Lookup(id string) (Advisory, bool) {
	load()
	a, pres := byID[strings.ToUpper(strings.TrimSpace(id))]
	if !pres {
		return Advisory{}, false
	}
	return *a, true
}

const (
	StatePatched    = "patched"
	StateVulnerable = "vulnerable"
	StateUnknown    = "unknown"
)

// Status is whether this build is patched against an advisory.
type Status struct {
	State string `json:"state"`
	// The Atlantiraptor release with the fix, if known.
	FixedIn       string `json:"fixed_in,omitempty"`
	UpstreamFixed string `json:"upstream_fixed,omitempty"`
	// This build: its release version, or "" for a development build.
	Running string `json:"running,omitempty"`
	// How the state was decided, for people.
	Reason string `json:"reason"`
}

// Claim is what a message says about an advisory: its ids and, from
// the advisory feed, the release that fixes it.
type Claim struct {
	IDs           []string
	FixedIn       string
	UpstreamFixed string
}

// StatusOf decides the status for the running binary.
func StatusOf(claim Claim) (Status, bool) {
	return statusFor(claim, config.ReleaseVersion())
}

// statusFor returns false when the claim names no advisory at all.
func statusFor(claim Claim, running string) (Status, bool) {
	running = strings.TrimSpace(running)
	this := "This development build"
	if running != "" {
		this = "This server (Atlantiraptor " + running + ")"
	}

	// Known to this build: the fix is compiled in.
	for _, id := range claim.IDs {
		if a, ok := Lookup(id); ok {
			return Status{
				State:         StatePatched,
				FixedIn:       a.FixedIn,
				UpstreamFixed: a.UpstreamFixed,
				Running:       running,
				Reason: fmt.Sprintf("%s includes the fix for %s, which shipped in Atlantiraptor %s.",
					this, a.ID, a.FixedIn),
			}, true
		}
	}

	fixed, ok := parseVersion(claim.FixedIn)
	if !ok {
		if len(claim.IDs) == 0 {
			return Status{}, false
		}
		return Status{
			State:   StateUnknown,
			Running: running,
			Reason: "This build does not list this advisory, and the message does not say " +
				"which Atlantiraptor release fixes it.",
		}, true
	}
	status := Status{
		FixedIn:       fixed.String(),
		UpstreamFixed: strings.TrimSpace(claim.UpstreamFixed),
		Running:       running,
	}
	current, ok := parseVersion(running)
	switch {
	case !ok:
		// A development build reports no release version. It was
		// built from a tree whose advisory list lacks this entry, so
		// it predates the fix.
		status.State = StateVulnerable
		status.Reason = fmt.Sprintf("Fixed in Atlantiraptor %s. %s predates that fix.", status.FixedIn, this)
	case current.Less(fixed):
		status.State = StateVulnerable
		status.Reason = fmt.Sprintf("Fixed in Atlantiraptor %s. %s does not have the fix yet.", status.FixedIn, this)
	default:
		status.State = StatePatched
		status.Reason = fmt.Sprintf("Fixed in Atlantiraptor %s. %s is that release or newer.", status.FixedIn, this)
	}
	return status, true
}

type semver [3]int

func parseVersion(s string) (semver, bool) {
	var v semver
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return v, false
	}
	for i, p := range parts {
		if p == "" || len(p) > 6 {
			return v, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || strconv.Itoa(n) != p {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

func (self semver) Less(other semver) bool {
	for i := range self {
		if self[i] != other[i] {
			return self[i] < other[i]
		}
	}
	return false
}

func (self semver) String() string {
	return fmt.Sprintf("%d.%d.%d", self[0], self[1], self[2])
}
