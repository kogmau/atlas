<div align="center">

# ATLAS

**A**ttack-surface **T**opology, **L**edger & **A**nalysis **S**ystem

A non-offensive attack-surface mapper written in Go — discovery as an engineering artifact, not a shell pipeline.

[![Go](https://img.shields.io/badge/Go-1.25-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-success)](go.mod)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**English** · [Português](README.pt-BR.md)

</div>

---

> [!WARNING]
> **Authorized use only.** ATLAS performs non-intrusive discovery — it sends no exploit payloads and has no code path that could. Even so, map only assets you own or have explicit written authorization to assess.

## What it is

ATLAS maps the externally reachable footprint of a domain — subdomains, origins hidden behind CDNs, live hosts, routes, endpoints recovered from JavaScript bundles — and turns it into a **de-duplicated, confidence-scored model** rather than a flat list of strings.

Chaining recon tools in a bash script is easy. The valuable part is what comes after discovery:

- **Canonical de-duplication.** `/api/users/123` and `/api/users/456` are one surface, not two findings.
- **Correlation.** An origin IP is only *confirmed* when two independent signals agree.
- **Confidence separated from severity.** Whether an asset is real is a measurement. Whether it matters is a judgment. They never get fused into one number.

## Quick start

```bash
go build -o atlas ./cmd/atlas
./atlas example.com
```

```
usage: atlas <target-domain> [--scope d1,d2] [--timeout 30s]

  --scope    comma-separated allowed domains/CIDRs (default: the target)
  --timeout  per-request HTTP timeout (default 30s)
```

Results land in `sessions/<target>_<timestamp>/`:

| File | Contents |
|---|---|
| `surface.json` | every fact, with kind, confidence, source and observation count |
| `report.html` | self-contained readable report |

**No external dependencies.** `go.mod` has no `require` block — everything is Go's standard library. Build it anywhere Go builds.

## The pipeline

Ten deterministic modules, each appending typed facts to a shared store:

```
DISCOVER → RESOLVE → FINGERPRINT → CRAWL → EXTRACT → CORRELATE → CLASSIFY → REPORT
```

| Module | Stage | What it does |
|---|---|---|
| `ct-logs` | discover | Certificate Transparency search (crt.sh) |
| `dns-brute` | discover | DNS brute-force with wildcard detection |
| `cdn-detect` | fingerprint | Identifies the CDN/WAF in front of the target |
| `origin-unmask` | resolve | Pivots toward the origin behind the CDN |
| `http-probe` | resolve | Liveness, status, response identity |
| `crawler` | crawl | Route, form and parameter inventory |
| `js-endpoints` | extract | Endpoints from bundles, including `.map` source-map reconstruction |
| `correlate` | correlate | Promotes facts to `Confirmed` only on independent corroboration |
| `classify` | classify | Groups endpoints and writes the summary (LLM advisor, optional) |
| `report` | report | Emits `surface.json` and `report.html` |

## Design commitments

**1. Scope is an enforced invariant, not a convention.** The shared HTTP client refuses any request whose host falls outside scope — *including redirects*. A target that 302s you to a third party cannot drag the scan out of bounds.

**2. The LLM advises, never executes.** `classify` sends facts and receives structured JSON back. A typed Go layer decides what to do with it. The model never gets a terminal, a request, or a decision.

**3. Confidence is not severity.** Every fact carries `Confirmed`, `Firm` or `Tentative` — how sure we are it is real, measured. Interest and risk are separate judgments. CVSS v4.0 removed report confidence from the base equation for the same reason.

**4. Canonical identity before storage.** Data-driven path segments collapse at ingestion (`/api/users/«id»`), and facts that hold across every endpoint are tagged `SYSTEMIC` and collapsed past a threshold, instead of emitting N copies of the same observation.

**5. Non-offensive is enforced in code.** There is no payload module to accidentally enable.

Full rationale in [`ARCHITECTURE.md`](ARCHITECTURE.md).

## LLM classification (optional)

The `classify` module uses a Groq-hosted model. It is optional — without a key, the pipeline runs and the other nine modules produce their output normally.

```bash
export GROQ_API_KEY=...        # or GROQ_API_KEYS for a comma-separated pool
export GROQ_MODEL=...          # optional, overrides the default
```

Keys are also read from `~/.pentest_keys`. **No key is ever stored in this repository.**

## Not implemented yet

Stated plainly so the table above is not read as more than it is:

- TLS fingerprint matching (JA3/JA4 via uTLS) — the HTTP client is Go's `net/http`, whose ClientHello a WAF can recognize and block
- Stateful diffing between runs — each run is currently point-in-time
- Wayback / passive DNS as discovery sources
- Favicon-hash pivoting

## Tests

```bash
go test ./...
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
