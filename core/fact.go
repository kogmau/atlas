package core

import (
	"fmt"
	"strconv"
	"time"
)

// Confidence is how sure ATLAS is that a fact is real — a MEASURED axis, kept
// strictly separate from any severity/interest judgment (CVSS v4.0 removed
// "Report Confidence" from its base equation for exactly this reason).
type Confidence int

const (
	Tentative Confidence = iota // single weak signal; needs corroboration
	Firm                        // strong multi-signal inference
	Confirmed                   // direct evidence (resolved record, matched fingerprint, OOB callback)
)

func (c Confidence) String() string {
	switch c {
	case Confirmed:
		return "confirmed"
	case Firm:
		return "firm"
	default:
		return "tentative"
	}
}

// MarshalJSON renders confidence as its label (e.g. "confirmed") rather than an
// opaque integer.
func (c Confidence) MarshalJSON() ([]byte, error) {
	return []byte(strconv.Quote(c.String())), nil
}

// UnmarshalJSON parses the label back into a Confidence, so the JSON report
// round-trips.
func (c *Confidence) UnmarshalJSON(b []byte) error {
	s, err := strconv.Unquote(string(b))
	if err != nil {
		return err
	}
	switch s {
	case "confirmed":
		*c = Confirmed
	case "firm":
		*c = Firm
	case "tentative":
		*c = Tentative
	default:
		return fmt.Errorf("unknown confidence %q", s)
	}
	return nil
}

// Kind classifies what a Fact describes.
type Kind string

const (
	KindSubdomain Kind = "subdomain"
	KindHost      Kind = "host"
	KindOriginIP  Kind = "origin_ip"
	KindURL       Kind = "url"
	KindEndpoint  Kind = "endpoint"
	KindParam     Kind = "param"
	KindForm      Kind = "form"
	KindHeader    Kind = "header"
	KindTech      Kind = "tech"
	KindReference Kind = "reference"
)

// Fact is one typed observation about the attack surface. It is identified by
// its canonical Key; two facts with the same Kind+Key are the same surface and
// are merged (their observation counts add up) rather than duplicated.
type Fact struct {
	Kind         Kind              `json:"kind"`
	Key          string            `json:"key"` // canonical identity — the dedup key
	Value        string            `json:"value"`
	Confidence   Confidence        `json:"confidence"`
	Source       string            `json:"source"`
	Attrs        map[string]string `json:"attrs,omitempty"`
	Observations int               `json:"observations"`
	FirstSeen    time.Time         `json:"first_seen"`
	LastSeen     time.Time         `json:"last_seen"`
}
