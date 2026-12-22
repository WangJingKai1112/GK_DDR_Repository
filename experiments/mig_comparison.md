# vivado_xsim_mig search

This report contains the StateRel-Evo main method only. It uses the platform protocol, 96-launch budget, selected-suite replay and public functional model recorded in manifest.json.

Direct/prepared behavior retention checks the selected suffix contract. Prepared retention counts successful charged preparations with actual bridge work. Accepted replacements additionally require both parents' selected behavior, their coverage union and lower standalone replay cost (one parent for compression). Replacement counts describe accepted relationships; final-suite cost is reported separately.

| Seed | Method | Public | Launches | Charged CK | Wall s | LLM calls/tokens | Direct behavior retained | Prepared behavior retained | Merge replacements | Compression replacements | Fresh suite | Replay CK | Status |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 7 | MO-StateRel-Evo | 180/201 | 96 | 9473602 | 7612.4 | 61/2323980 | 1 | 3 | 2 | 0 | 180 | 1270372 | completed |
| 19 | MO-StateRel-Evo | 177/201 | 96 | 9490454 | 6811.2 | 47/1454553 | 3 | 6 | 8 | 0 | 177 | 592824 | completed |
| 43 | MO-StateRel-Evo | 177/201 | 96 | 9468036 | 6242.7 | 32/1082287 | 1 | 3 | 2 | 0 | 177 | 790392 | completed |

Per-evaluation curves, original functional families, reporting groups, correctness flags, probe costs and suite completion/request costs are retained in comparison.json and each method summary.
