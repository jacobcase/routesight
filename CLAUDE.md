# Routesight project conventions for Claude

## Source of truth

- **Security spec:** `docs/security-spec.md` states, precisely, every requirement whose violation would create a vulnerability or break a security property: threat model, wire formats, crypto, authn/authz, inbound and outbound defenses, audit, privilege and supervision. Implement and review security-relevant code against it.
- **Design:** `docs/design.md` describes the latest desired program state: what the system does and its user-visible contracts. Use it as the spec for everything else. Together the two specs must be complete; nothing the system does should be specified only in the decision log.
- **Checks:** `docs/checks.md` lists requirements to be enforced by tests, lints or CI jobs. Delete a row when its check lands.
- **Decision log:** `docs/decisions.md` records why the design is the way it is, one entry per decision, including the alternatives that were rejected.
- **Release qualification:** `docs/release-qualification.md` lists pre-release test, doc-cleanup, and process gates that aren't design decisions but must land before v1 ships.

## Decision log

Record a decision when you choose between alternatives with long-lived consequences — wire formats, crypto constructions, auth schemes, persistence, deployment topology, or a deliberate scope exclusion. Skip code-style choices, library version pins, and anything obvious from the code. The shape:

```markdown
### D-NNNN: <the decision, one line>
- **Status:** Accepted | Open · **Date:** YYYY-MM-DD
- **Decision:** 1–3 sentences.
- **Why:** the reasons, including any security reasoning.
- **Rejected:** each alternative considered, and why it lost.
- **Revisit if:** what would make this worth reopening.
- **Affects:** the `docs/security-spec.md` / `docs/design.md` sections that implement it.
```

- IDs are stable and never reused or renumbered; new entries take the next number after the highest in use.
- An `Open` entry states a question that hasn't been decided. Don't resolve one without the operator.
- Until the v1 tag, edit entries in place when a decision changes; git keeps the history. From v1 on the log is append-only: a changed decision gets a new entry that names the one it replaces.
- Links go one way. Entries name the spec sections they affect; `docs/security-spec.md` and `docs/design.md` do not cite decision IDs.

## Git conventions

- Default branch is `master`.
- Conventional Commits style for messages.

## Tooling preferences

- Default to `go install` for Go-based dev tools; only fall back to `brew install` when there is no Go-install path.
- For Python work, always use `uv` (never `pip` / `pip3`). For one-off scripts needing dependencies, create a subdirectory with a temporary `uv` project. Avoid Python dependencies newer than 1 month.

## Planning artifact rules

- The specs (`docs/security-spec.md`, `docs/design.md`) are *what is*. The decision log is *why we chose this*. Don't put rationale narratives into the specs — they belong in the log.
- When the design needs to change, update the spec first — `docs/security-spec.md` for anything security-relevant, `docs/design.md` otherwise; if the change reflects a decision, update the log in the same change.
- When a requirement can be enforced by a test, lint rule, or CI check, write the check rather than more prose. Until the check exists it is a row in `docs/checks.md`; once it exists, delete the row, and the spec states the rule briefly and names the check.

## Formal reviews
- Code, performance, security, and other reviews live in `docs/reviews/<review-type>-<YYYY-MM-DD>.md`. For example, `docs/reviews/perf-review-<YYYY-MM-DD>.md`
- First line of reviews should be `**Rev:** <commit sha the review ran against>`.
- When running Trail of Bits security skills, write all findings reports to ./docs/reviews/tob-<skill-name>-<YYYY-MM-DD>.md unless the skill specifies otherwise.
- Findings use severity {Critical, High, Medium, Low, Info} and reference `docs/security-spec.md` or `docs/design.md` by section heading.
- "X isn't specified" is a finding only when an implementer would plausibly get X wrong in a way that hurts security or correctness. Otherwise it's left to implementation.
- Do not edit the specs or the decision log from review sessions — review output is a finding, never a patch. Patches happen in a separate session after triage.
