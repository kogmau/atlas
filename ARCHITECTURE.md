# ATLAS — Architecture & Methodology

This document grounds every design decision in a documented technique from the
2024–2026 state of the art (autonomous-agent research, DAST confidence models,
and ASM engineering). Where a decision fixes a concrete flaw observed in prior
tooling (VANTAGE, ctf-suite), that is noted inline.

---

## 1. Pipeline

```
DISCOVER → RESOLVE → FINGERPRINT → CRAWL → EXTRACT → CORRELATE(graph) → CLASSIFY(llm) → REPORT
```

Each stage is a deterministic Go module that only *appends* typed facts to a
shared store. No stage sends an exploit payload — the tool has no such code path.

## 2. The canonical asset model (fixes duplicate-finding noise)

Every discovered thing is normalized to a canonical key **before** it enters the
store. Query-string-only variants and data-driven path segments collapse:

```
/_next/image?url=…&w=32   ┐
/_next/image?url=…&w=3840  ├─► surface:  /_next/image?url=«img»&w=«n»   (1 node, 9 observations)
/api/users/123            ┐
/api/users/456            ├─► surface:  /api/users/«id»                 (data-driven node)
```

This is ZAP's *Sites Tree + Data-Driven Nodes* idea applied at ingestion.
Systemic facts (e.g. a missing security header present on every endpoint) are
tagged `SYSTEMIC` and collapse after a threshold (default 5) instead of emitting
N copies.

> Directly fixes the failure seen in prior tooling: 9 identical
> `api_surface` findings for one Next.js image-proxy route.

## 3. Confidence vs. severity (two orthogonal axes)

- **Confidence** (0–100): how sure we are the asset/relation is real. Measured.
  - `Confirmed` — direct evidence (200 + matched fingerprint, resolved A record, OOB callback).
  - `Firm` — strong multi-signal inference.
  - `Tentative` — single weak signal; needs corroboration.
- **Interest/severity**: a separate judgment (exposure, sensitivity), never fused
  into confidence.

CVSS v4.0 removed *Report Confidence* from the base equation precisely because
certainty belongs to the scanner, not the vulnerability. ATLAS honors that split.

> Fixes prior tooling fusing CVSS and certainty (a public asset scored a
> "confirmed CVSS 6.5").

## 4. Multi-signal corroboration

A relation is promoted to `Confirmed` only with independent corroboration, e.g.
an origin-IP candidate must satisfy **both** a CT-history/SPF pivot **and** a
VHost check (request the candidate IP with `Host:` + TLS SNI set to the target
and match response identity, absence of `cf-ray`). Single-signal stays `Firm`.

## 5. Transport: JA4-matched TLS client

Modern WAFs fingerprint the TLS `ClientHello` (JA3/JA4). A Python `requests`
client spoofing a Chrome `User-Agent` is blocked because its JA4 says "Python".
ATLAS is Go and ships a uTLS-based transport that emits a browser-shaped
`ClientHello`, so discovery isn't fingerprint-blocked. This evades *blocking*,
never *authentication* — it stays non-offensive.

> This is a real engineering differentiator and the reason the tool is Go, not a
> bash pipeline.

## 6. LLM as advisor/classifier only

```
[facts] → [LLM] --(strict JSON schema)--> [Go validator] → [graph annotations / summary]
```

- The model **never** receives a shell or an action gate. It emits
  `response_format: json_schema` objects only.
- Used for: clustering endpoints by function, naming likely tech from weak
  signals, and drafting the executive summary. Never for generating payloads.
- Groq key-pool with round-robin rotation (reuse existing rotator), via **API**,
  never UI scraping (UI scraping breaks on DOM changes and leaks session cookies).
- Tool output is **compacted** (local parse/summarize) before entering the
  context window — no raw 15 MB logs fed back. Sliding window + running
  "current state" summary controls token budget.

## 7. Graph model (the portfolio differentiator)

Assets are nodes; relations are edges (`RESOLVES_TO`, `SERVES`, `REFERENCES`,
`BEHIND_CDN`, `LEAKS`). This enables *visibility* queries a flat list cannot:
"which leaked reference reaches an asset that serves tenant data?" — presented as
a graph in the report, not an exploit path to execute.

Backing store starts as an embedded graph (in-memory + JSON snapshot); a Neo4j
adapter is a later option. Query surface: simple typed traversals.

## 8. Stateful diff

Each run snapshots the graph. The next run computes `added / removed / changed`
against the last snapshot — first-seen timestamps, newly-opened ports, retired
subdomains. Drift is the headline, not a full re-dump.

---

## 9. Module contract

```go
// A Module contributes typed facts to the store. It must be non-offensive:
// discovery and observation only. Enforced by review + the absence of any
// payload/exec helper in internal/.
type Module interface {
    Name() string
    // Stage this module runs in (DISCOVER, RESOLVE, ...).
    Stage() Stage
    // Run appends Facts; it must never mutate another module's facts.
    Run(ctx context.Context, store *Store, scope *Scope) error
}
```

`Scope` enforces the allow-list (domains/CIDRs); any request off-scope, or a
redirect that leaves scope, is dropped by the shared HTTP client — a
first-class invariant, not a per-module afterthought.

---

## 10. Mapping to a recognized methodology

Discovery coverage is tracked against **OWASP WSTG — Information Gathering
(WSTG-INFO-01…10)**, so the report can state completeness ("mapped 8/10
INFO checks") instead of an arbitrary iteration count. This is what makes
coverage *measurable* rather than tool-driven.
