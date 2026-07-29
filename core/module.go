package core

import "context"

// Stage orders the pipeline. A module declares the stage it belongs to.
type Stage int

const (
	StageDiscover Stage = iota
	StageResolve
	StageFingerprint
	StageCrawl
	StageExtract
	StageCorrelate
	StageClassify
	StageReport
)

func (s Stage) String() string {
	switch s {
	case StageDiscover:
		return "discover"
	case StageResolve:
		return "resolve"
	case StageFingerprint:
		return "fingerprint"
	case StageCrawl:
		return "crawl"
	case StageExtract:
		return "extract"
	case StageCorrelate:
		return "correlate"
	case StageClassify:
		return "classify"
	case StageReport:
		return "report"
	default:
		return "unknown"
	}
}

// Env is the shared context handed to every module.
type Env struct {
	Target string
	Scope  *Scope
	Store  *Store
	HTTP   *Client
	// Analysis is populated by the classify stage (the LLM advisor). It is nil
	// when classification was skipped (e.g. no API key configured).
	Analysis *Analysis
}

// Module contributes typed facts to the store. Modules are DISCOVERY-ONLY:
// they observe, never send exploit payloads. There is deliberately no payload
// or command-execution helper anywhere in this package for one to call.
type Module interface {
	Name() string
	Stage() Stage
	Run(ctx context.Context, env *Env) error
}
