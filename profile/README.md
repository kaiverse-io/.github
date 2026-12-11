# Kaiverse

**Kaiverse** builds autonomous digital employees, portable agent memory, and deterministic verification harnesses designed around explicit human-in-the-loop safety and outcome contracts.

## Open-Source Foundations

- [`chassis`](https://github.com/kaiverse-io/chassis) — Copier template that stamps AI-native Python repositories with CI guardrails, harness hooks, coverage ratchets, and `OUTCOMES.md` / `CONSTITUTION.md` contracts from commit 1.
- [`qortia`](https://github.com/kaiverse-io/qortia) — Portable memory service for AI agents over Postgres + pgvector (hybrid BM25 + vector RRF recall, entity graph traversal, background reflection, outcome-linked confidence decay, and Postgres RLS multi-tenancy).
- [`agnova`](https://github.com/kaiverse-io/agnova) — Runtime harness for [Buzz](https://github.com/block/buzz) agents (`buzz-acp`), handling lifecycle supervision, TLS/WebSocket proxy tunneling, memory checkpoints, and operator-owned DNA integrity.
- [`.github`](https://github.com/kaiverse-io/.github) — Organization-wide security policy, issue/PR defaults, reusable CI primitives, and project-agnostic governance-as-code.

## Engineering Contracts

Every Kaiverse repository is built around explicit, versioned contracts rather than ad-hoc prompts:

- **`AGENTS.md`** — Canonical repository context, architecture rules, and tool boundaries for human and AI contributors.
- **`CONSTITUTION.md`** — Non-negotiable operating invariants: evidence hierarchy (`observed` vs `inferred` vs `hypothesis`), blind review, safety veto, and truthful reporting.
- **`OUTCOMES.md`** — Measurable customer outcomes, KPIs, and guardrail counter-metrics tied to pull requests via automated gates.

## Contributing & Security

- Read our [Contribution Guidelines](https://github.com/kaiverse-io/.github/blob/main/CONTRIBUTING.md) and [Code of Conduct](https://github.com/kaiverse-io/.github/blob/main/CODE_OF_CONDUCT.md) before opening a pull request.
- Please report security vulnerabilities privately as described in our [Security Policy](https://github.com/kaiverse-io/.github/blob/main/SECURITY.md).
