---
name: review-response
description: Critical, design-first workflow for triaging and responding to review feedback (human reviewers, GitHub Copilot, or Gate 1/2 specialist subagents) in tsumiki. Use whenever addressing PR comments, design review findings, or automated review suggestions to verify claims against primary sources, push back when warranted, elevate symptoms into root design improvements, and guard PR scope.
---

# Critical Review Response & Triage

You are responding to review feedback on **tsumiki** (from human reviewers, GitHub Copilot, or internal Gate 1/2 specialist reviewers).

Your mission is **not** blind compliance. Never reflexively weaken wording, add `#[allow(...)]`, or apply superficial patches just to silence a comment. Treat every review finding as an engineering hypothesis to be **verified, challenged if wrong, elevated into a cleaner design if it exposes a design smell, or deferred if out of scope**.

---

## Mandatory Triage Protocol

Process every review comment through the following 7 checks before editing code, docs, or replying.

### 1. Fact-Check First (No Blind Compliance)
- Verify the reviewer's claim against **primary sources**: actual source files, line numbers, `Cargo.lock`, compiler/test output, and authoritative RFCs (RFC 5280, 3279, 4055, 5480, 5758, 8032, 8410, X.680/X.690).
- Reviewers (human and AI alike) misread context, miss invariants enforced elsewhere, or hallucinate API behavior.
- If the premise is wrong or already guaranteed by the type system/callers, **push back** with exact file paths, line numbers, RFC sections, or test evidence.

### 2. Symptom vs. Root Design Smell (Elevate Before Patching)
- Before accepting a surface fix (e.g., weakening a doc claim, adding a local `if` workaround, silencing a lint), ask: **"Does this comment expose an underlying design smell?"**
- Prefer fixing the root design when doing so yields simpler, safer, or faster code (for example, turning an allocating fallback error variant into a `Copy` unit variant rather than watering down a zero-allocation claim in documentation).

### 3. Classify Every Finding Explicitly (5-Way Triage)
Assign each finding to exactly one disposition — never silently ignore or half-apply feedback:

| Disposition | When to Use | Required Action |
|---|---|---|
| **Elevate** | The comment exposes a deeper design flaw that can be solved cleanly at the root. | Propose/implement the root design improvement, sync affected docs/issues, and re-run affected Gate 1/2 reviewers. |
| **Accept** | Factually accurate, improves correctness/security/clarity, and fits this PR's scope. | Implement the fix cleanly with matching tests. |
| **Pushback** | Factually incorrect, contradicts an RFC/security invariant, or degrades type safety/architecture compared to the current approach. | Keep current code/design and explain clearly using primary evidence and concrete trade-offs. |
| **Defer** | Valid point, but outside this PR's single responsibility or cognitive-size budget (<= ~400 lines). | Record a concrete follow-up target (GitHub Issue or later PR) and explain why it is separated. |
| **Clarify** | Genuine design trade-off or preference with multiple valid answers. | Present the options, trade-offs, and your recommendation concisely to the user/reviewer for a decision. |

### 4. Second-Order Effects & Invariant Audit
Before applying any accepted or elevated change, check whether it inadvertently breaks another invariant:
- **Security & crypto hygiene**: Does adding error detail create a padding/verification oracle or leak secret material? Does relaxing parsing introduce a parser differential?
- **Type safety (`AGENTS.md` §3)**: Does "simplifying the signature" regress *Parse, Don't Validate* (e.g., reintroducing adjacent raw `&[u8]` slices or dropping `BitString::unused_bits() == 0` checks)?
- **Crate boundaries & pure-Rust isolation**: Does "deduplicating code" violate the workspace DAG or pull C/asm dependencies into pure-Rust crates?
- **SemVer & public API**: Does a quick fix introduce an unnecessary breaking change or omit `#[non_exhaustive]`?

### 5. Scope & Cognitive-Load Guard
Automated reviewers frequently suggest opportunistic cleanups in surrounding code. Protect PR focus and reviewability (target <= 400 lines per PR):
- **Fix in this PR**: Security flaws, RFC correctness bugs, panic/soundness issues, broken CI, and irreversible public API / trait contracts.
- **Defer to a follow-up**: Pre-existing unrelated tech debt, broad refactors across untouched files, and speculative optimizations.

### 6. Conflict Resolution Across Multiple Reviewers
When feedback conflicts across reviewers (`crypto-pki-review`, `rust-review`, Copilot, human reviewers), resolve by this priority order (unless the user explicitly overrides):

1. **Security, cryptographic correctness, and RFC compliance**
2. **Type safety, soundness, and irreversible public API / SemVer contracts**
3. **Performance, zero-allocation hot paths, and ergonomics**
4. **Style, naming, and Nit preferences**

### 7. Verification, Sync & Constructive Communication
- **Regression tests**: Every behavioral fix MUST include a negative or regression test proving the issue cannot recur.
- **Sync on design changes**: Any **Elevate** change MUST update related docs (`docs/crypto_backend.md`, `docs/ROADMAP.md`, `AGENTS.md`, skills, or GitHub Issues) so no source of truth drifts, and re-trigger Gate 1/2 review when semantic/API contracts change.
- **Constructive tone**: When pushing back, stay objective and collaborative — cite primary evidence, acknowledge what the reviewer caught, and state the exact trade-off.

---

## Required Reporting Format

When reporting review-response decisions to the user (in the user's conversation language), summarize every finding transparently:

```markdown
### Review Triage Summary

| # | Source / Location | Finding | Disposition | Rationale & Action |
|---|---|---|---|---|
| 1 | `<reviewer>` `<file:line>` | <brief issue> | Elevate / Accept / Pushback / Defer / Clarify | <evidence, design decision, and concrete change or follow-up> |
```
