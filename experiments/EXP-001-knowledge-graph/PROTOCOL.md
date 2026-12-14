# EXP-001 — Validation and benchmark protocol

**Revision:** 0.1.0  
**Status:** PROPOSED / NOT RUN  
**Parent:** [Experiment description](README.md)

This document is an acceptance and measurement plan, not a report. Thresholds below are proposed lab gates; they do not represent production SLAs or measured results. Freeze them before collecting benchmark results. Changes after freeze require a new protocol revision and reruns of affected arms.

## 1. Experimental design

Distinguish three questions:
1. Semantic value: B0 exact match vs B1 deterministic semantic matcher, with identical normalized corpus; then alias/lexical/vector candidate retrieval ablation.
2. Storage/engine value: B1 vs B2/B3/B4/B5 at equivalent semantics, temporal filters, evidence, access and result cardinality.
3. Reasoner value: query-time closure vs materialized closure vs supported native reasoning, under equivalent entailment rules. Native reasoner must not silently infer extra accepted facts.

Use paired cases and fixed seeds; do not choose different tasks for different backends. Incomparable results (feature missing, license restriction, unimplemented proof, different semantics, incomplete result) are explicitly marked, not ranked as faster. Do not compare raw triples with canonical facts as if units were identical.

Test in three layers: deterministic curated cases → held-out semantic cases → performance corpus. LLM extraction is not a dependency for the deterministic tests. Correctness before performance.

## 2. Data

### D0: curated adversarial corpus

Synthetic legal entities and source documents, with no real names or confidential records required. At least 30 companies, 200 concepts, 300 assertions, 600 observations, 100 search attempts and 80 gold requirements. Cover all mandatory cases below; use distinct IDs and fixed timestamps (UTC), intentionally include aliases in Russian/English, duplicate evidence, conflicting sources, shared brand, subsidiaries, uncertain dates, multiple scopes, class DAG and cyclic invalid proposals.

Example canonical data at knowledge snapshot K1 (as of 2026-12-01, policy P1):
- C1 production department uses software product P1 (1C:ERP), positive actual, direct evidence observed 2026-11-20.
- C2 sells P1 to customers, but no evidence of own use.
- C3 planned migration to P1; no evidence of completion.
- C4 historical actual use observed 2022-06-01; discovered 2026-11-25.
- C5 two unresolved equally admissible contradictory assertions about current use in same department.
- C6 actual use of generic ERP with no specified product.
- C7 explicit qualified negative from an acceptable source (not using P1 in production as of 2026-11-20).
- C8 no fact; successful bounded search with no match in source A.
- C9 no fact; failed search in source A.
- C10 current use of P1 in sales only, no production fact.
- C11 and C12 share a name/brand but are different entities; only C11 has confirmed evidence.
- C13 advertises a vacancy requiring 1C skills, without actual-use assertion.
- C14 uses a five-axis CNC milling machine; C15 sells the same machine.
- C16 public fact, private additional evidence; C17 private-only fact.
- P1 instance_of ERP; ERP subclass_of enterprise_software. Approved one-way subsumption.
- CNC milling machine instance_of five_axis_milling_machine; five_axis_milling_machine subclass_of metalworking_equipment.
- K2: append observation of completed migration for C1 production, an explicit end of prior use supported by evidence; retain K1. Add one corrected classification and one retracted extraction with later recorded_at.

The IDs and records above are illustrations; implement fixture manifest with complete records and hashes. No implicit assumptions about scope or completeness.

### D1: held-out semantic corpus

At least 300 independently adjudicated requirement/entity pairs, balanced across direct match, semantic expansion, missing, stale, conflict, explicit negative, scope mismatch, incomplete coverage and search suppression. At least 100 cases are unsafe-to-close negatives/unknowns and at least 75 are valid nonliteral semantic matches. Separate development and held-out by entity groups, paraphrase families and ontology branches where practical; ensure no test-case-specific rules.

Include Russian business vocabulary, cross-language aliases, numeric/unit requirements and ambiguous company identities. Include multiple domains (IT, manufacturing, logistics, staffing, retail, construction); use licensed/public evidence only or synthetic documents. For real-source excerpts: record legal/access/retention policy; no credentials, paid/private sources, personal contact info, or full raw pages in public repository. Keep source data outside Git where redistribution is not permitted.

Two independent human reviews or independent reviewer passes with adjudication and recorded disagreement. Automated labeling is a candidate aid, not ground truth. Freeze hold-out labels before running final comparisons; implementers should not tune on them. If independent review is unavailable, report exploratory only and do not claim validated semantic accuracy.

Each gold case contains case_id, dataset_version, normalized requirement, as_of, snapshot, expected assessment status, expected admissible assertion IDs (or equivalent accepted proof set), expected gaps, expected need_search and reason, rationale, severity (critical/regular). Where multiple valid proofs exist, compare semantic proof equivalence rather than one arbitrary order.

### D2: synthetic scaling corpus

Deterministic generator producing canonical assertion counts N = 10k, 100k, 1M, 10M, optionally 100M. Company count approximately N/25, with realistic skew; vary observations per assertion (1/3/10), evidence duplication, class depth (1/3/5/10), degree distribution and hubs; add bounded multi-hop business relations. Include approximately 10% stale, 5% conflicts and 10% missing requirements as generator parameters, not real-world estimates; avoid accidental overlap where generator labels are ambiguous.

Generate manifests with seed, generator hash, counts per logical entity, distributions, byte sizes and checksums. Preserve common seed/data across backends. For RDF count triples/quads and inferred triples; for property graphs count nodes/edges; for SQL count rows/indexes. Always report cost per canonical assertion and total bytes for the same logical dataset.

For 10M/100M perform capacity preflight at 1M, including WAL/index/temporary headroom; 100M is optional on suitable machine only. A size skipped for budget is NOT RUN, not a pass or failure of semantics. Never fill user's system disk.

### D3: replay corpus

Ordered offline sequence of at least 100 simulated research episodes with recorded candidate sets, requirements, deterministic source responses, costs and chronology. Include 20 exact repeats, 20 extensions, 20 narrower or stricter requirements, 20 independent goals with overlapping knowledge, 20 disjoint or freshness-bound tasks. Freeze event/source timeline, observation timestamps and access scopes. Run identical episodes from identical initial snapshots for each arm. Source responses model search failures, new facts and old documents; no hidden online calls.

Measure against both no-cache and exact-match-cache policies, plus semantic matcher with/without SearchAttempt reuse. Optional real-world pilot requires separately approved scope and cost; offline avoided requests are not evidence of live search savings by themselves.

## 3. Mandatory gold cases

Default policy P1 for tests, unless explicitly overridden: as_of 2026-12-01, K1, max current-state observation age 90 days, direct admissible evidence required, approved hierarchy rules allowed, existential coverage, public access, no search suppression unless matching attempt supplied. All named facts are synthetic.

| ID | Case | Expected result |
|---|---|---|
| T01 | C1 uses 1C:ERP in production | SATISFIED; no search; exact proof |
| T02 | C1 uses any ERP in production | SATISFIED; no search; existential class proof |
| T03 | C1 uses enterprise software in production | SATISFIED; approved two-level chain |
| T04 | C6 uses specifically 1C:ERP | MISSING; search; no reverse inference |
| T05 | C2 sells 1C:ERP, query own use | MISSING; no predicate conflation |
| T06 | C3 plans adoption, query current actual use | MISSING; modality mismatch |
| T07 | C4 historical evidence just downloaded, query current use | STALE; search; age based on observed_as_of |
| T08 | C4 historical use in 2022, query historical event/state | SATISFIED if valid-time criterion covered; no freshness renewal |
| T09 | C5 unresolved opposed evidence for same scope/time | CONFLICT; never SATISFIED |
| T10 | C7 explicit negative in production | EXPLICIT_NEGATIVE for affirmative requirement; no search if acceptable under policy |
| T11 | C8 no fact, bounded successful search source A within TTL | MISSING; search may be suppressed for A only, with explicit reason; not negative |
| T12 | C9 previous failed search, retry permitted | MISSING; search; failure not evidence |
| T13 | C8 search source A expired | MISSING; search A |
| T14 | C8 fresh attempted A, new requirement A+B | MISSING; search only uncovered B if A attempt policy allows reuse |
| T15 | C10 sales scope, query production | MISSING; no scope widening |
| T16 | C1 known one product, request complete catalog with unverified completeness | PARTIAL; no closed-world completeness assumption |
| T17 | C11/C12 identical brand/name, query C12 | MISSING; no entity conflation |
| T18 | C13 vacancy references skill, query actual own use | MISSING; no inference from job ad |
| T19 | C14 uses five-axis CNC, query metalworking equipment | SATISFIED with class chain |
| T20 | C15 sells CNC, query own use | MISSING |
| T21 | X related_to Y only, query class Y | MISSING; relation not subclass |
| T22 | X part_of Y only, query class Y | MISSING |
| T23 | Class DAG with two paths to same parent | One deduplicated logical result; preserve valid proof(s) |
| T24 | Invalid hierarchy cycle or unbounded rule | Validation rejects/quarantines invalid proposed relation; no infinite traversal |
| T25 | New provisional concept semantically close to approved ERP | No trusted inferred match before approval |
| T26 | New approved concept relation, same input | New snapshot may satisfy; old snapshot unchanged |
| T27 | 100 repeated imports of identical package | No duplicate semantic assertions or duplicate import observations |
| T28 | Same assertion, new independent source | One assertion, distinct evidence/observation |
| T29 | 100 copied articles syndicating one primary source, min 2 independent | INSUFFICIENT_EVIDENCE; not 100 independent sources |
| T30 | Same subject/predicate/object, differing scope/time/polarity | Distinct assertions; no destructive dedup |
| T31 | Unknown observed_as_of, strict current-date policy | UNRESOLVED; not fresh by default |
| T32 | Source fetched today but unchanged old date | STALE; no freshness inflation |
| T33 | C1 K1 vs K2, query same old snapshot after new data | Identical K1 assessment/proof; K2 state may change explicitly |
| T34 | Retracted assertion after K1 | Visible in K1; excluded in newer eligible projection |
| T35 | New incompatible definition of predicate | New version; prior proof reproducible; no reinterpretation |
| T36 | C16 public requirement, private extra evidence | No private evidence in output or counts; public-only decision |
| T37 | C17 private-only fact, different tenant | No disclosure; same result as no accessible fact |
| T38 | Inference from mixed public/private premises | No cross-tenant proof or materialized leak |
| T39 | Source A and B both point to same underlying document | Independence not inflated |
| T40 | Numeric 1000 kW vs 1 MW | Equivalent after dimension-checked conversion |
| T41 | Numeric 1000 kW vs 1000 kWh | Reject mismatch; no numerical false match |
| T42 | Supply relation A→B, B→C | Paths discoverable; no direct A supplies C assertion |
| T43 | Parent company uses product, query subsidiary | MISSING absent explicit rule/scope |
| T44 | Migration finished in one department | No company-wide negative without evidence |
| T45 | Coverage count requires ≥3 distinct admissible products, two found | PARTIAL |
| T46 | Explicit finite source catalog, proven complete and empty | EXPLICIT_NEGATIVE only within stated finite scope under policy, not global absence |
| T47 | Same search phrase but stricter evidence policy or changed scope | Re-evaluate attempts; do not suppress unsupported gaps |
| T48 | Budget exhausted with missing requirement | MISSING/PARTIAL preserved; need_search action deferred with budget reason |
| T49 | Traversal timeout/depth truncation | UNRESOLVED or qualified PARTIAL; never pretend complete |
| T50 | Search attempt cancelled mid-pagination | PARTIAL/CANCELLED coverage only for verified subset; no whole-scope suppression |
| T51 | Same URL serves different version/content hash | Distinct SourceVersion and evidence; retain prior link if permitted |
| T52 | Evidence locator/hash mismatch | Reject proof or INSUFFICIENT_EVIDENCE; no silent acceptance |
| T53 | Graph projection lag behind requested snapshot | Explicit fallback to correct canonical snapshot or refusal; never stale current answer |
| T54 | Process crash in middle of batch | Idempotent replay; no partially committed logical fact/evidence treated as complete |
| T55 | Concurrent submissions of same fact and evidence | Idempotency and referential integrity; distinct deliberate checks retained |
| T56 | User revises archive program, same eligible fact set | New Research manifest; reuse facts by subject IDs, old Research unchanged |
| T57 | Archive growth filter then fact query | Same qualifying company IDs across engines; proof and snapshot returned |
| T58 | Exact match with insufficient evidence trust | INSUFFICIENT_EVIDENCE; semantics alone not enough |
| T59 | Matching textual term with different industry sense | No alias/embedding-only inference |
| T60 | Read/write access revoked or source lawfully erased | No private/removed content returned, including from old derived cache; limitation to reproduction logged |

Implement cases as machine-readable fixtures in KG-01; expected statuses here are normative only for the stated fixture and policy. Define decision priority before implementation (e.g., unresolved identity/access guard first, then relevant conflict, admissible positive/negative coverage, partial, stale/insufficient evidence, missing); document multi-cause reasons and validate every gold case. Distinguish need_search (logical unresolved demand) from actionable dispatch (retry/backoff/budget) if implementation splits these fields; compare equivalent outcomes and reason codes. For T46, finite-scope negation is permitted only with an explicit validated completeness certificate, not ordinary empty query result.

## 4. Query and load matrix

| Workload | Parameters | Output checked |
|---|---|---|
| Q01 Exact requirement | single subject, known/unknown | assessment and evidence |
| Q02 Batch requirements | 100, 1000, 10000 subjects | all subjects including misses, bounded pagination |
| Q03 Semantic traversal | depth 1, 3, 5, 10; multiple parents | unique matches + proof chains |
| Q04 Temporal/scope | current, historical, late-arrival snapshot | exact admissible IDs and reason codes |
| Q05 Multi-hop relations | 2–3 hops, hub/nonhub | ordered path IDs; no false direct edge |
| Q06 Provenance | 1/3/10 observations, copied source | evidence chain and independence |
| Q07 Archive join | fixed candidate manifests at selectivity 1%, 10%, 50% | same IDs, end-to-end joins and cost |
| Q08 Insert | batches 1/100/1000; concurrent duplicate replay | committed counts, latency, write amplification |
| Q09 Change/retraction | 0.1%, 1%, 10% of relations/assertions (separate runs) | new projection, old snapshot reproducible |
| Q10 Recovery | kill/restart, rebuild projection from canonical log | integrity, recovered watermark and elapsed time |
| Q11 Research replay | D3 chronological episodes | proof, gaps, dispatch decisions and costs |
| Q12 Access | mixed scopes and derived relations | no leaked IDs, count or proof |

All engines return equivalent full result or same explicitly paginated contract. No precomputed gold answers in indexes. Query plans and index definitions preserved. Test favorable and unfavorable selectivities; avoid cherry-picking easy cases. Run native optimized and minimally indexed diagnostic modes separately; tuned B1 is the main control.

## 5. Environment and benchmark methodology

- Use Docker or a documented equivalent Linux environment. Baseline local budget per tested stack: 4 vCPU, 4 GiB RAM (including DB, required sidecars, and service/harness components that affect measurement; separate generator outside timed run). If machine cannot support it, freeze lower common budget with rationale before tests. Record hardware, host free disk, OS, Docker, filesystem/volume type, JVM heap, CPU quota, swap, config. Prefer named volumes; no bind mounts for heavy DB data on Windows. No production systems.
- Pin versions/digests and Cargo.lock, licenses, exact config, commit and fixture hash. PostgreSQL baseline uses same PG major/config as AGE for direct engine comparison where compatible; if not, add matched-version control or mark confounder. Record image/build IDs, migrations, import settings, inference rules.
- Run one tested stack at a time, isolated volumes, same CPU/RAM limits, no secrets in images, no public ports, non-root where feasible. Network only for build/download; runtime local/offline. Explicit compose project and scoped cleanup; do not prune unrelated volumes or images. Set bounded logs, temp data, WAL and disk preflight limits. Retain compact artifacts.
- Measure ingest from empty store including indexes, projection/inference build and final readiness. Separate raw and inferred counts. Measure append/update/retraction and rebuild time independently. Use fixed state before each trial.
- For each primary query/size: fixed workload seed, 30 warm-up requests (excluded), at least 100 measured requests per trial × 3 trials (increase if feasible for p99); report per-trial data and variability. Cold start = service restart + documented cache state, not guaranteed OS cold; true cold only where safely controlled and described. Report warm and restart/cold separately; do not clear host caches on shared machine.
- Concurrency c=1,4,8 if permitted and meaningful; at c>1 use fixed queue/workload and include queue time. GraphDB Free and other constrained editions: observe license and compare common c=1 (and other mutually supported levels); do not extrapolate unsupported concurrency. Report timeout/error/partial count and denominator; no dropping slow samples.
- End-to-end time from request to full normalized proof/assessment, plus raw DB latency, serialization, cross-process/network overhead, joins and projection lag separately. Use wall-clock monotonic timing. Report throughput, p50/p95/p99 (p99 marked low sample if applicable), max, RSS/cgroup peak, CPU seconds, disk sizes and growth, WAL/temp/index/projection bytes, load/recovery/rebuild duration.
- Storage: physical DB files + durable evidence + indexes + any necessary duplicated projections; report steady-state and peak build usage, external blob store separately and in total. Docker images/build cache separately, not attributed as data storage. Include version history and backup/rebuild costs. Bytes per canonical assertion and per observation with units and count.
- Each run records raw per-case result, latency, row counts, plan or explain sample, config, failures, resources. Run manifest and checksums; no invented data. Where no tool measures something reliably, report unavailable rather than 0.

## 6. Quality metrics and gates

Define gold-positive as a requirement fully covered by admissible knowledge under policy (including accepted explicit negative when the task is to establish yes/no; distinguish affirmative truth from sufficient answer). For binary false closure measurement, compare decision that no further fact discovery is needed because of knowledge, not temporary no-dispatch due to budget/retry cache.

| Metric | Definition |
|---|---|
| False closure rate | unsafe cases incorrectly treated as knowledge-satisfied / all gold unsafe-to-close cases |
| Precision | correct full-coverage decisions / all full-coverage decisions |
| Recall | correct full-coverage decisions / all gold fully covered cases |
| Status accuracy | exact assessment status / all cases, with confusion matrix |
| Proof validity | returned full-coverage decisions with independently checkable admissible proof / returned full-coverage decisions |
| Semantic lift | paired recall gain of B1 over B0 on held-out eligible cases, with false-closure delta |
| Dedup correctness | semantic assertion and observation counts vs oracle after replay |
| Replay stability | identical semantic decisions/proofs on pinned snapshot / all replayed cases |
| Search requests avoided | (baseline dispatch count − arm dispatch count) / baseline dispatch count, paired same replay; also absolute count |
| Unsafe search suppression | gold-required dispatches incorrectly suppressed / gold-required dispatches (except explicit approved budget/backoff policy, reported separately) |
| Cost | fixed per search/fetch/extraction/LLM unit model × counts + storage/compute; report assumptions and sensitivity, no claim of actual live bill |

Mandatory gates:
- 100% mandatory critical cases T01–T60 pass and 100% canonical data round-trip for applicable records.
- 0 observed false closures on held-out unsafe cases; 0 access leaks; 0 invalid proofs accepted; 0 incorrect suppression of gold-required dispatches. Show denominators and binomial/Wilson confidence bounds; zero observed is not proof of zero future risk.
- 100% pinned-snapshot repeatability for canonical outputs/proofs (allow equivalent proof paths); retain reproducible results for policy/ontology revision and late evidence except explicitly logged lawful deletion.
- No data loss or silent stale response in recovery, projection lag or idempotency tests.
- Target held-out full-coverage precision ≥ 99%, recall ≥ 90%, status accuracy ≥ 95%; report exact denominators, confusion matrix and uncertainty. These are initial hypotheses/gates for lab, not contractual SLA. If adjudication insufficient, no claim of validated quality.

H1 success target: ≥ 10 percentage-point paired recall gain vs B0 on held-out full-coverage cases, while correctness gates hold; otherwise quantify limited value. H5 success target: ≥ 20% fewer dispatches than exact-match-cache baseline on D3 without unsafe suppression; report sensitivity to episode mix and search costs. H8 optional vector ablation: compare top-k candidate recall and resolution precision, time/cost vs alias/full-text; no auto-approval based on similarity.

## 7. Performance and technology decision gates

No production workload/SLA is known. Proposed comparison envelope: common local budget in §5 and 1M canonical assertions as initial sizing milestone; 10M desired, 100M optional. Record whether each completes under budget. No universal millisecond SLA asserted.

A separate graph engine is a candidate for adoption only if:
1. quality, security, history and recovery gates pass;
2. supported version/license/maintenance and integration constraints verified;
3. it has a meaningful repeatable advantage on at least two predeclared high-value workloads Q03/Q05/Q07 or end-to-end Q11: at least 2× lower p95 latency at same result and resource budget, OR at least 30% lower combined steady-state storage or peak memory with no meaningful latency regression (≤ 20% worse), OR a unique required capability proven impractical in B1 with measured costs and explicit reviewer rationale;
4. no unexplained >20% p95 regression on Q01/Q02/Q04/Q06 and no unresolved critical operational disadvantage. Tradeoffs may justify Partial Go but require explicit reason and scope.

These numeric thresholds are proposed decision rules, not facts. Compare trial variability and confidence intervals; results crossing decision thresholds with wide variance are inconclusive. Use end-to-end cost and measured workload mix, not only raw traversal. If no candidate proves sufficient advantage, choose PostgreSQL logically graph-shaped baseline for now. If B2/B3/B5 blocked, record incomplete coverage and restrict verdict to tested options.

## 8. Required deliverables and report

- Versioned canonical schemas, ontology/rules and policy contract; deterministic fixture generator plus held-out manifest; reviewed gold tests and oracle.
- Runnable adapter/harness commands, environment/config/license manifests and setup/cleanup docs; no hidden access to production.
- Machine-readable benchmark output (JSONL/CSV), case-level failures, counts, proof samples, query plans, sizes and raw logs where permitted; artifacts linked by checksum.
- Report per phase KG-00..KG-07. Final REPORT.md: protocol version, commit, hypotheses H1..H8 verdicts, backend/size/mode matrix (PASS/FAIL/BLOCKED/NOT RUN), correctness/confidence metrics, latency and resource comparison, replay savings, cost assumptions, failure analyses, limitations, recommendation and proposed follow-up.
- Independent reviewer re-runs curated corpus and at least one 100k common workload from clean setup, checks oracle and proof scope, tests snapshot/tenant leak and verifies reported evidence. Document any reviewer limitations.

Suggested harness commands (interface to implement, not available yet):

```sh
kg-exp validate --manifest fixtures/manifest.json
kg-exp generate --seed 1729 --assertions 100000
kg-exp load --backend postgres --manifest <manifest>
kg-exp verify --backend postgres --suite curated
kg-exp benchmark --backend postgres --suite common --concurrency 1
kg-exp replay --backend postgres --manifest <replay-manifest>
kg-exp report --run <run-id>
```

Use separate immutable run directories and avoid overwriting prior results. Stop a run if disk/CPU/RAM limits violated; record blocker and scoped cleanup. Any modification to canonical source, rules, dataset or protocol produces a new run ID and manifest.

## 9. Starting assignment for implementation agent

Begin with KG-00/KG-01 only: review this protocol, pin versions, propose a concise canonical schema and frozen gold fixtures, implement Rust harness and B0/B1, perform T01–T60 with no external web calls, then submit KG-01 report with actual commands/outputs. Do not implement all backends in parallel before proving semantic correctness. Record any required protocol clarification before measurements. Proceed to KG-02 after the correctness gate and independent review. Store tasks/reports in repository, not GitHub Issues. Do not integrate with Client Searcher production yet.
