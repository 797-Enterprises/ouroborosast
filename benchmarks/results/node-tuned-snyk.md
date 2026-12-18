# Benchmark: Node.js / Express, rules tuned on nodejs-goof and juice-shop, with Snyk Code

Generated 2026-12-18 14:06 UTC. No model calls.

> **Provisional.** No person has reviewed the labels for nodegoat, dvna, nodejs-goof. Treat every number below as a draft.

> **Note, added by hand.** Three things make this less than a clean test. The OpenGrep NoSQL rule was narrowed
> after looking at its hits on DVNA (tuned OpenGrep had 6 false places before that, 2 after), so the line below
> about no rule being written while looking at this code does not hold for OpenGrep on DVNA. Three label
> changes (DV70, DV71, part of NG14) were made after seeing tuned results; the NG14 one gives CodeQL one of its
> two gains. And the answer keys were extended on 2026-12-16 after reading places Snyk Code reported (each
> truth file's header lists the entries), which is why the holdouts now have 33 labelled vulnerabilities, not 32.
>
> This is a personal, unofficial comparison, not a benchmark by or for Snyk. Snyk Code ran from the Snyk CLI
> (1.1309.1) with no ignores recorded, so its "tuned" rows repeat the stock ones: its rules can't be tuned here.

## Holdout targets

The comparison to quote: no rule was written while looking at this code.

| Engine | Rules | Vulns found | Recall (95% CI) | Real / false / unlabelled | Precision | F1 | Hardening | Precision if hardening is noise |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| OpenGrep | untuned | 12 of 33 | 36% (22% to 53%) | 18 / 2 / 0 | 90% | 0.52 | 3 | 78% |
| OpenGrep | tuned | 13 of 33 | 39% (25% to 56%) | 19 / 2 / 0 | 90% | 0.55 | 3 | 79% |
| CodeQL | untuned | 18 of 33 | 55% (38% to 70%) | 21 / 0 / 0 | 100% | 0.71 | 27 | 44% |
| CodeQL | tuned | 20 of 33 | 61% (44% to 75%) | 24 / 0 / 0 | 100% | 0.75 | 27 | 47% |
| Snyk Code | untuned | 16 of 33 | 48% (33% to 65%) | 24 / 3 / 0 | 89% | 0.63 | 35 | 39% |
| Snyk Code | tuned | 16 of 33 | 48% (33% to 65%) | 24 / 3 / 0 | 89% | 0.63 | 35 | 39% |

### By weakness

| Weakness | Labelled | OpenGrep untuned | OpenGrep tuned | CodeQL untuned | CodeQL tuned | Snyk Code untuned | Snyk Code tuned |
|---|---:|---:|---:|---:|---:|---:|---:|
| CWE-79 | 5 | 2 | 2 | 1 | 1 | 2 | 2 |
| CWE-89, CWE-943 | 4 | 1 | 1 | 4 | 4 | 1 | 1 |
| CWE-798 | 3 | 1 | 1 | 0 | 2 | 2 | 2 |
| CWE-307 | 2 | 0 | 0 | 1 | 1 | 1 | 1 |
| CWE-1333 | 2 | 1 | 1 | 2 | 2 | 1 | 1 |
| CWE-200, CWE-532 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| CWE-352 | 2 | 2 | 2 | 1 | 1 | 2 | 2 |
| CWE-601 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| CWE-94, CWE-95 | 2 | 1 | 1 | 1 | 1 | 1 | 1 |
| CWE-117 | 1 | 0 | 0 | 1 | 1 | 0 | 0 |
| CWE-256 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| CWE-312 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| CWE-640 | 1 | 0 | 0 | 0 | 0 | 1 | 1 |
| CWE-384 | 1 | 0 | 0 | 1 | 1 | 0 | 0 |
| CWE-502 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| CWE-611 | 1 | 1 | 1 | 1 | 1 | 0 | 0 |
| CWE-78 | 1 | 0 | 1 | 1 | 1 | 1 | 1 |
| CWE-918 | 1 | 0 | 0 | 1 | 1 | 1 | 1 |

## Targets the rules were tuned on

Untuned rows are a fair comparison. Tuned rows are not: the rules were written against this code.

| Engine | Rules | Vulns found | Recall (95% CI) | Real / false / unlabelled | Precision | F1 | Hardening | Precision if hardening is noise |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| OpenGrep | untuned | 3 of 20 | 15% (5% to 36%) | 3 / 3 / 0 | 50% | 0.23 | 1 | 43% |
| OpenGrep | tuned | 8 of 20 | 40% (22% to 61%) | 8 / 3 / 2 | 62% to 77% | n/a | 1 | 57% |
| CodeQL | untuned | 10 of 20 | 50% (30% to 70%) | 11 / 3 / 0 | 79% | 0.61 | 9 | 48% |
| CodeQL | tuned | 14 of 20 | 70% (48% to 85%) | 15 / 4 / 1 | 75% to 80% | n/a | 9 | 52% |
| Snyk Code | untuned | 7 of 20 | 35% (18% to 57%) | 7 / 0 / 0 | 100% | 0.52 | 10 | 41% |
| Snyk Code | tuned | 7 of 20 | 35% (18% to 57%) | 7 / 0 / 0 | 100% | 0.52 | 10 | 41% |

## What tuning changed

- **nodegoat, OpenGrep:** finds 0 more, loses 0; false places 0 → 0
- **nodegoat, CodeQL:** finds 1 more, loses 0; false places 0 → 0. Gained: NG14
- **nodegoat, Snyk Code:** Snyk Code rules cannot be tuned; tuned = findings left after ignores recorded in Snyk
- **dvna, OpenGrep:** finds 1 more, loses 0; false places 2 → 2. Gained: DV02
- **dvna, CodeQL:** finds 1 more, loses 0; false places 0 → 0. Gained: DV12
- **dvna, Snyk Code:** Snyk Code rules cannot be tuned; tuned = findings left after ignores recorded in Snyk
- **nodejs-goof, OpenGrep:** finds 5 more, loses 0; false places 3 → 3. Gained: GF01, GF02, GF04, GF06, GF08
- **nodejs-goof, CodeQL:** finds 4 more, loses 0; false places 3 → 4. Gained: GF11, GF12, GF18, GF20
- **nodejs-goof, Snyk Code:** Snyk Code rules cannot be tuned; tuned = findings left after ignores recorded in Snyk

## Targets

| Target | Role | Commit | Vulnerable | Safe | Hardening | Labels signed by |
|---|---|---|---:|---:|---:|---|
| nodegoat | holdout | `c5cb68a7084e` | 19 | 5 | 7 | nobody yet |
| dvna | holdout | `9ba473add536` | 14 | 5 | 9 | nobody yet |
| nodejs-goof | tuned-on | `add14ba59e98` | 20 | 5 | 6 | nobody yet |

## How to read this

- A **place** is one line and one kind of weakness, however many rules hit it.
- A report counts when it is within 3 lines of a label and of the same CWE family.
- Precision is a range while some places are unlabelled: low end if all of them are noise, high end if all are real.
- **Hardening** counts true but deployment-dependent reports (cookie flags, rate limits on ordinary pages). They are left out of precision and recall; the last column shows precision if they count as noise.
- Authorization and business-logic flaws are not labelled: no pattern or data-flow rule expresses them.
- Recall is against the labelled issues only. Vulnerabilities nobody has labelled are invisible to it.

Versions: OpenGrep 2.1.0, opengrep-rules f1d2b562b414, CodeQL 2.27.7, CodeQL suite security-extended
