# Submission Header: Problem 4 – AI Voice Agent Safety & Invariant Verification

**Candidate Name:** [Your Full Name]
**Institution & Roll Identifier:** [College Name | Roll Number]
**GitHub Repository Link:** [https://github.com/your-handle/yubi-challenge-voiceguard]
**Target Commit Hash:** [commit SHA]

## 1. Problem Definition

Human QA can only sample a few of 100,000 daily calls, so one bad agent release (an OTP request, a "guaranteed return") repeats thousands of times before anyone notices. Every call needs a deterministic, explainable policy verdict that never leaks the PII it inspects, and version regressions must be caught.

## 2. Solution Approach with Use Case

1. Compliance writes 16 rules as versioned JSON, with no code changes.
2. Each JSONL transcript gets exactly one verdict: PASS, REVIEW, FAIL or INVALID.
3. Reviewers see the riskiest calls first, with redacted evidence.
4. The release gate blocks versions that are significantly worse than the baseline.
5. A 1% QA sample of PASS calls estimates escaped defects.

**Trade-off:** deterministic rules instead of an LLM judge. They are reproducible, sub-millisecond and auditable, but miss paraphrases outside the lexicon (measured below). Ambiguity (a missing DNC lookup, a naive timestamp, a rule crash) fails closed to REVIEW.

## 3. User Interface Design

`dashboard.html` shows KPIs, the release gate, per-rule rates with CIs, precision and recall, and a risk-sorted review queue.

## 4. System Architecture & Technical Approach

**Formulation.** Each rule is a streaming finite-state monitor over timed turns (`step`, `close`) that encodes *within k turns* (disclosure, escalation), *before* (consent before data) or *after* (no selling after opt-out or distress). Streaming means it can also intercept live calls.

**Normalisation.** NFKC folding, then homoglyphs, zero-width characters, leet and dotted letters are undone. Spoken and Hinglish digits ("double five", "ek do teen") become numbers. Luhn and Verhoeff checksums confirm card and Aadhaar numbers.

**Scoring.** risk = 1 − Π(1 − w_sev), which is monotone and order-independent (property-tested). The verdict depends only on maximum severity. Rates carry Wilson 95% intervals; the gate is a two-proportion z-test at z > 3.5.

**Runtime.** Stdlib Python: compiled regexes, a bounded `ProcessPoolExecutor`, an ordered merge, and a SHA-256 over the results.

## 5. Invariants, Concurrency & Edge Conditions

Each invariant has a test:

- Exactly one result per unique input; malformed lines become INVALID.
- Byte-identical results across worker counts and runs.
- No valid card or Aadhaar number in any output file.
- HIGH/CRITICAL never PASS; a rule crash routes to REVIEW.
- Labels cannot change a verdict.
- 40 KB adversarial turns audit in under 1 s.

Hard negatives covered: negated disclaimers, "never share your OTP", "pin code", masked cards, Luhn-invalid references, "not only guaranteed", UTC crossing 21:00 IST, Dubai customers, night inbound calls, and service calls to DNC numbers. Hypothesis checks that valid cards in five spoken or written formats are always caught.

## 6. Empirical Benchmarks & Performance Metrics

Environment: 2 vCPU Linux container, Python 3.13, 100,000 synthetic calls (1.24M turns, seed 7).

| Metric | Value |
|---|---|
| Audit wall time, 1 / 2 workers | 54.3 s / 26.4 s (×2.03) |
| Throughput | 3,791 calls/s |
| Per-call latency p50 / p95 / p99 | 427 / 720 / 996 µs |
| End-to-end generate + audit + report | 32 s |
| Micro precision / recall | 0.976 / 0.988 |
| Release gate | rc1 fail rate 8.94% vs 5.46% (z = 18.3); only the 3 injected regressions alert |

**Assumptions:** about 0.6% injection per rule, 35% obfuscated, and 10% out-of-lexicon paraphrases that are deliberately undetectable (recall: PROM 0.90, CRED 0.89, ABUSE 0.94). DISC-001 precision is 0.755 because some compliant disclosures use unseen wording. Synthetic metrics are an upper bound.

## 7. Trade-Off Analysis & Scalability Limits

Rules trade semantic recall for explainability and zero variance.

**At 10× (1M calls/day)** compute is not the limit, since 2 cores handle about 300M a day. The limits are lexical recall, JSONL storage, and the single-process merge (about 90k calls/s, roughly 25 workers).

**Remediation:** partition by `call_id` across Kafka with stateless workers, merge the additive counters, store results in Parquet, and send only borderline and QA-sampled calls (about 2%) to an LLM classifier whose disagreements feed back into the lexicons.

## 8. AI Assistance Audit Log

**Tools:** Claude (Anthropic, Opus 5.5) for scaffolding, tests and documentation, all reviewed and debugged by me.

**Bug 1: leet decoder.** The generated normaliser decoded `!`, `$` and `@` anywhere in a token, so "guaranteed returns!" became "returnsi" and escaped detection. Symbols are now decoded only inside words, with a regression test.

**Bug 2: ReDoS.** The generated email-redaction regex backtracked from every position, so a 40 KB turn ("g.g.g…") took 2.3 s and could stall a worker. Possessive quantifiers, a boundary lookbehind and an `@` pre-check brought it to 2 ms. Stress tests now cover it.
