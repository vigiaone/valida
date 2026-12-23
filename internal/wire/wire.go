// Package wire is what the panel and the scanner say to each other (/api/v1/scanner/...). The
// scanner has no database: it claims a round, keeps it alive and hands in one result.
package wire

import "time"

// The kinds of round.
const (
	KindScan  = "scan"  // nuclei against the target
	KindCheck = "check" // "test the connection": a few requests, no nuclei
)

// Why a round is not valid. The panel translates them; free text never travels.
const (
	ReasonAddress  = "address"            // the address does not resolve, or is not one a target may have
	ReasonDown     = "unreachable"        // no answer before the scan began
	ReasonSlow     = "brake_slow"         // the brake: the target became slow
	ReasonFailing  = "brake_failing"      // the brake: the target stopped answering
	ReasonFew      = "too_few_requests"   // nuclei hardly sent anything
	ReasonEarly    = "stopped_early"      // nuclei gave the target up and still said all was well
	ReasonErrors   = "too_many_errors"    // more than one request in ten failed
	ReasonRefused  = "refused"            // the target turned most requests away (429, 503...)
	ReasonTime     = "time_limit"         // the round's time ran out
	ReasonCanceled = "canceled"           // somebody pressed stop
	ReasonScanner  = "scanner_error"      // nuclei did not run properly
	ReasonLost     = "scanner_lost"       // the scanner stopped reporting (set by the panel)
	ReasonLate     = "outside_the_window" // it could not start in time (set by the panel)
)

// Target is where to look.
type Target struct {
	Name    string `json:"name"`
	URL     string `json:"url"`               // the real name: https://app.example.org
	Address string `json:"address,omitempty"` // the internal service, host:port or tls:host:port; empty = the URL itself
}

// Profile is how hard to look. The panel has already held it to the file's limits.
type Profile struct {
	Name             string   `json:"name"`
	Rate             int      `json:"rate"`        // requests per second
	Concurrency      int      `json:"concurrency"` // templates at the same time
	TimeoutSeconds   int      `json:"timeout_seconds"`
	Retries          int      `json:"retries"`
	MaxMinutes       int      `json:"max_minutes"`
	Severities       []string `json:"severities"`
	ExcludeTags      []string `json:"exclude_tags"`
	ExcludeTemplates []string `json:"exclude_templates"`
}

// Brake is when to stop for the target's sake.
type Brake struct {
	SlowFactor int `json:"slow_factor"` // times slower than before the scan
	SlowFloor  int `json:"slow_floor_ms"`
	Strikes    int `json:"strikes"` // bad probes in a row
}

// Job is a claimed round.
type Job struct {
	ID       int64     `json:"id"`
	Claim    string    `json:"claim"` // proves the round is still this scanner's
	Kind     string    `json:"kind"`
	Target   Target    `json:"target"`
	Profile  Profile   `json:"profile"`
	Brake    Brake     `json:"brake"`
	Deadline time.Time `json:"deadline"`
	// OpenTemplates are the templates with an open finding here: the scanner says which of them
	// this round's settings include, because only those can say that a finding is gone.
	OpenTemplates []string `json:"open_templates,omitempty"`
}

// ClaimRequest asks for work.
type ClaimRequest struct {
	Kind             string `json:"kind"`
	NucleiVersion    string `json:"nuclei_version"`
	TemplatesVersion string `json:"templates_version"`
}

// Progress is what the heartbeat carries.
type Progress struct {
	Claim    string `json:"claim"`
	Requests int64  `json:"requests"`
	Planned  int64  `json:"planned"`
	Latency  int    `json:"latency_ms"`
}

// ProgressReply says whether to go on.
type ProgressReply struct {
	Cancel bool `json:"cancel"`
}

// Finding is one match. Never the request or the response: they may hold secrets.
type Finding struct {
	Template string `json:"template"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Matcher  string `json:"matcher,omitempty"`
	Path     string `json:"path"` // no host, no query string
}

// Result ends a round.
type Result struct {
	Claim            string    `json:"claim"`
	Valid            bool      `json:"valid"`
	Reason           string    `json:"reason,omitempty"`
	Seconds          int       `json:"seconds"`
	Templates        int64     `json:"templates"`
	Requests         int64     `json:"requests"`
	Planned          int64     `json:"planned"`
	Errors           int64     `json:"errors"`
	Baseline         int       `json:"baseline_ms"`
	Peak             int       `json:"peak_ms"`
	NucleiVersion    string    `json:"nuclei_version"`
	TemplatesVersion string    `json:"templates_version"`
	Findings         []Finding `json:"findings"`
	Covered          []string  `json:"covered"`
}

// Severities are nuclei's, worst first. "info" is not offered: it only says what a site is made of.
var Severities = []string{"critical", "high", "medium", "low"}

// AlwaysExcluded are the kinds of template that may hurt a target. No setting turns them on.
var AlwaysExcluded = []string{"intrusive", "dos", "fuzz", "fuzzing", "bruteforce", "brute-force", "default-login"}
