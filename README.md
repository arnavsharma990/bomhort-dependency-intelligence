# Dependency Intelligence

A working prototype of the enrichment layer and dependency signals described in the
**BOMHort Dependency Intelligence** mentorship (OpenSSF / LFX, Winter 2026).

It answers three questions about a package version - **is it outdated, is its product end-of-life,
has it been withdrawn** - from slow, rate-limited, sometimes-unavailable upstreams, and it is honest
about every answer: each fact carries its source and timestamp, and a question nobody could answer
is returned as **not evaluated**, never as clean.

> Standalone prototype, not a BOMHort module. It explores the design questions of
> [#481](https://github.com/seebom-labs/BOMHort/issues/481), [#489](https://github.com/seebom-labs/BOMHort/issues/489),
> [#509](https://github.com/seebom-labs/BOMHort/issues/509), [#510](https://github.com/seebom-labs/BOMHort/issues/510),
> [#529](https://github.com/seebom-labs/BOMHort/issues/529) and
> [#649](https://github.com/seebom-labs/BOMHort/issues/649).

## The problem

A fleet can be free of known CVEs and still be a liability: a dependency three majors behind, a
runtime that stopped receiving fixes, a release the registry yanked. The data exists upstream, but
every source is slow, rate-limited, sometimes wrong, or unavailable in air-gapped setups - and each
answers in its own shape. The prototype makes those answers **uniform, cached, attributable and
bounded**, then derives signals on top.

## What it does

| Capability | Where |
|---|---|
| Enrichment layer: cache, TTL, negative caching, per-source rate limits, retries with backoff/`Retry-After`, provenance, offline mode | `internal/enrich`, `internal/fact` |
| Outdated components and version distance ([#509](https://github.com/seebom-labs/BOMHort/issues/509)) | `internal/signal`, `internal/source/depsdev.go` |
| End-of-life for runtimes, distros and frameworks ([#510](https://github.com/seebom-labs/BOMHort/issues/510)) | `internal/source/endoflife.go` |
| Publication status: deprecated (npm) / yanked (PyPI) ([#529](https://github.com/seebom-labs/BOMHort/issues/529)) | `internal/source/registry.go` |
| SBOM intake: CycloneDX, SPDX 2.3 JSON, PURL lists | `internal/sbom` |
| REST API and liquid-glass dashboard | `internal/api`, `web/` |
| Offline / air-gapped behaviour ([#649](https://github.com/seebom-labs/BOMHort/issues/649)) | `-offline`, fixture source |

Base-image attribution ([#532](https://github.com/seebom-labs/BOMHort/issues/532)) is the documented
stretch goal and intentionally not implemented.

## Architecture

```mermaid
flowchart LR
  subgraph consumers [Consumers]
    UI["Liquid-glass dashboard"]
    CI["CI / agent / curl"]
  end
  subgraph server [Go server]
    API["HTTP API<br/>/api/enrich · /api/facts · /api/sources"]
    SIG["Signal layer<br/>outdated · EOL · publication"]
    ENG["Enrichment engine<br/>TTL · negative cache · offline · stale"]
    STORE[("Fact store<br/>LRU + JSON snapshot")]
    LIM["Per-source token buckets<br/>retries + backoff"]
  end
  subgraph upstream [Upstreams]
    DD["deps.dev"]
    EOL["endoflife.date"]
    REG["npm / PyPI registries"]
    FIX["fixture source"]
  end
  UI --> API
  CI --> API
  API --> ENG
  API --> SIG
  ENG <--> STORE
  ENG --> LIM
  LIM --> DD
  LIM --> EOL
  LIM --> REG
  LIM --> FIX
  ENG --> SIG
```

One fact model, one engine, one policy: sources only speak their upstream's language, so a new
source cannot forget caching, limits or provenance.

### Enrichment flow

```mermaid
sequenceDiagram
  autonumber
  participant C as Client
  participant A as API
  participant E as Engine
  participant S as Fact store
  participant U as Upstream
  C->>A: POST /api/enrich {input, kinds}
  A->>A: parse SBOM / PURLs, de-duplicate
  loop every (subject, kind)
    A->>E: Enrich
    E->>S: Get(subject, kind)
    alt fresh cached fact
      S-->>E: fact
    else miss or expired
      alt offline
        E-->>A: stale fact (marked) or not_evaluated
      else online
        E->>U: Fetch (token bucket)
        alt definite answer
          U-->>E: value or negative reason
          E->>S: Put (definite answers only)
        else transient error
          E->>U: retry with backoff / Retry-After
          E-->>A: stale cache or not_evaluated
        end
      end
    end
    E-->>A: fact + provenance
  end
  A->>A: derive signals
  A-->>C: signals + facts + stats
```

### Fact lifecycle

```mermaid
stateDiagram-v2
  [*] --> Missing
  Missing --> Answered: source answers
  Missing --> NotEvaluated: offline / error / unsupported
  Answered --> Cached: OK, or negative with a reason
  Cached --> Fresh: within TTL
  Fresh --> Expired: TTL passes
  Expired --> Cached: refreshed
  Expired --> Stale: source fails or offline
  Stale --> Cached: served with a reason
  NotEvaluated --> [*]: never stored
```

`NotEvaluated --> [*]` is the point: a transient failure never becomes a cached "nothing found"
(BOMHort [#481](https://github.com/seebom-labs/BOMHort/issues/481)).

## Enrichment policy

| Rule | Value | Why |
|---|---|---|
| TTL `versions` / `eol` / `publication` | 24 h / 7 d / 6 h | refresh proportional to how fast truth changes |
| Negative TTL | 30 min | a 404 today may exist tomorrow |
| Max attempts | 3 | transient 429/5xx only |
| Retry base | 250 ms, full jitter | public APIs are shared |
| `Retry-After` | honoured, capped 5 s | the server knows better |
| Rate limit | token bucket per source (5/s, burst 10) | never hammer a public API |
| Response cap | 10 MiB | no unbounded reads |
| Cache bound | LRU, 10 000 facts | a worker lives for weeks |
| Offline | no source call; stale served and marked | air-gapped must still be useful |

## Signals

**Outdated ([#509](https://github.com/seebom-labs/BOMHort/issues/509))** - latest *release* is the
highest non-pre-release; distance on numeric parts (`v` stripped, epoch kept):

| current → latest | distance | severity |
|---|---|---|
| 1.2.3 → 1.2.3 | current | info |
| 1.2.3 → 1.2.4 | patch | info |
| 1.2.3 → 1.3.0 | minor | info |
| 1.2.3 → 2.0.0 | major | warning |
| 2.0.0 → 1.9.0 (installed newer) | unknown | info |
| `abc` → 1.0.0 | unknown | info |

**End of life ([#510](https://github.com/seebom-labs/BOMHort/issues/510))** - product from a data
table, cycle matched most-specific-first; critical past EOL, warning within 90 days.

```mermaid
flowchart TD
  P["PURL"] --> M{"rule matches?"}
  M -- no --> NE["not_evaluated<br/>no-eol-mapping"]
  M -- yes --> PR["product"]
  PR --> C["cycle candidates<br/>1.22.3 -> 1.22, 1<br/>deb distro-12 -> 12"]
  C --> LC{"cycle in feed?"}
  LC -- no --> NEG["negative<br/>no-cycle"]
  LC -- yes --> F["fact: eol · latest · lts · support"]
```

**Publication ([#529](https://github.com/seebom-labs/BOMHort/issues/529))** - npm `deprecated`,
PyPI per-file `yanked`; other ecosystems are reported unsupported, not clean.

## Offline and failure handling

```mermaid
flowchart TD
  Q["subject + kind"] --> C{"cached?"}
  C -- yes --> F{"fresh?"}
  F -- yes --> R1["return fact"]
  F -- no --> O{"offline?"}
  O -- yes --> R2["return stale fact<br/>reason: offline"]
  O -- no --> N["fetch from source"]
  N --> OK{"answered?"}
  OK -- yes --> R3["cache + return"]
  OK -- no --> R4["stale fact if any<br/>else not_evaluated"]
  C -- no --> O
```

Three outcomes, never conflated: **answered**, **definitely nothing** (negative with a reason),
**could not evaluate** (reason, no cache entry).

## Use cases

1. **Triage a project's SBOM** - paste CycloneDX/SPDX, see outdated, EOL and withdrawn components with source and time.
2. **Fleet audit** - feed many PURLs, filter majors-behind and past-EOL packages.
3. **Air-gapped instance** - `-offline` plus a seeded snapshot: cached answers served and marked, the rest explicitly not evaluated.
4. **Agent / CI consumer** - JSON with per-signal provenance.
5. **Source development** - the fixture source replays recorded answers, no network.

## Design decisions

- **D1 - One generic fact model, not a table per signal.** `(subject, kind) -> value` with provenance and expiry makes negative caching, offline handling and "why unknown" uniform.
- **D2 - Only definite answers are cached** ([#481](https://github.com/seebom-labs/BOMHort/issues/481)): OK, or negative *with a reason*; transport errors are retried, never remembered.
- **D3 - One shared cache/engine abstraction** ([#489](https://github.com/seebom-labs/BOMHort/issues/489)): the next fix cannot miss one copy.
- **D4 - Provenance is part of the answer**: source, status, reason, retrieval time, expiry.
- **D5 - "Not evaluated" is first-class** ([#649](https://github.com/seebom-labs/BOMHort/issues/649)): unreachable, offline or unsupported never silently looks clean.
- **D6 - Offline serves stale, marked**: within TTL normally, past it labelled; no cache means not evaluated.
- **D7 - TTL per kind, shorter for negatives.**
- **D8 - Per-source budgets and bounded retries.**
- **D9 - Version distance is conservative** ([#509](https://github.com/seebom-labs/BOMHort/issues/509)): pre-releases are not newer; unparseable or installed-newer is unknown, never guessed.
- **D10 - EOL mapping is data, not code** ([#510](https://github.com/seebom-labs/BOMHort/issues/510)).
- **D11 - Extension: publication status** ([#529](https://github.com/seebom-labs/BOMHort/issues/529)) over checksum verification ([#516](https://github.com/seebom-labs/BOMHort/issues/516)): it completes the "untrustworthy" question with the same registry client; checksums remain a natural next source.
- **D12 - Fixtures are a first-class source**: deterministic demo and tests, and the snapshot shape an air-gapped deployment needs.

**At fleet scale**, the same shape maps to one ClickHouse table keyed by `(subject, kind)` with
`source`, `status`, `reason`, `retrieved_at`, `expires_at` and a JSON value column
(ReplacingMergeTree). TTL becomes a query predicate, not a schema migration; a materialized view can
project any signal that later needs a columnar scan. Measuring that cost on a real corpus is the next
step, not an assumption made here.

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | liveness, offline flag, uptime |
| `GET` | `/api/sources` | sources, per-source counters, TTL policy |
| `GET` | `/api/demo` | bundled CycloneDX demo document |
| `POST` | `/api/enrich` | `{"input": "<SBOM>", "purls": [...], "kinds": [...]}` → signals, facts, stats |
| `GET` | `/api/facts?subject=<purl>` | stored facts and provenance for one subject |
| `GET` | `/` | dashboard |

```bash
curl -s localhost:8099/api/enrich -H 'Content-Type: application/json' \
  -d '{"purls":["pkg:npm/lodash@4.17.20"]}' | jq '.signals[] | {kind, summary, source: .provenance[0].source}'
```

## Running

```bash
go run ./cmd/server -demo          # recorded facts, no network
go run ./cmd/server -demo -offline # cache-only behaviour
go run ./cmd/server               # live sources
go run ./cmd/server -h            # -addr, -snapshot, -fixtures
```

Open <http://127.0.0.1:8099>, press **Load demo SBOM**, then **Enrich**.

## Testing

```bash
go test ./... -race
```

| Test | Pins |
|---|---|
| `internal/enrich/engine_test.go` | cache reuse, no caching of transient failures, retries, cancellation, negative caching, TTL expiry, offline/stale, unsupported fallthrough |
| `internal/fact/store_test.go` | LRU eviction, certainty-only storage, snapshot round trip, expiry |
| `internal/signal/version_test.go` | parsing, ordering, pre-releases, distance |
| `internal/signal/signal_test.go` | outdated/EOL/publication derivation, visible not-evaluated |
| `internal/sbom/parse_test.go` | CycloneDX (nested), SPDX, PURL list, de-duplication |
| `internal/api/server_test.go` | enrich from PURLs and SBOM, validation, facts provenance, static pages |

## Roadmap against the mentorship plan

| Week | Milestone | This prototype |
|---|---|---|
| 1-2 | source-coverage research note | source contracts + mapping table stub |
| 3-4 | design document | design decisions, fact model, TTL policy |
| 6 | enrichment layer + one source in the API | done: engine + deps.dev + API |
| 8 | #509 and #510 in API and UI | done: outdated, EOL, dashboard |
| 9-11 | chosen extension, larger corpus, cost | #529 started; ClickHouse cost still to measure |
| 12 | docs, maintenance guide, coverage numbers | this document; coverage measurement still to do |

Open questions kept explicit: sources per ecosystem and honest coverage reporting; whether the fact
store stays generic at ClickHouse scale; refresh/TTL policy per source; offline as snapshot vs.
not-evaluated (both supported here); package-to-EOL-product matching; which signals belong in
policy rather than display.

## Limitations

- In-memory fact store with a JSON snapshot, not ClickHouse; no fleet-scale measurement yet.
- deps.dev is queried at most 10 pages deep.
- The EOL mapping table is deliberately small; endoflife.date is per product, not per library.
- Publication status covers npm and PyPI only.
- No policy engine, no Angular UI (one embedded page keeps it a single binary), no base-image attribution.
- Version distance is a documented numeric approximation, not an ecosystem comparator.

## License

Apache-2.0, the same as BOMHort. Built as a prototype for the BOMHort Dependency Intelligence
mentorship; SBOM formats, PURL conventions and issue references come from the BOMHort project.
