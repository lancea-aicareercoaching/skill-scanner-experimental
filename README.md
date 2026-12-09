# Skill Scanner V2 - Experimental

An isolated experiment that re-engineers how Skill Scanner V1 turns scanner output into a recommendation and a publication decision. **Not production.** V1 (`lancea-aicareercoaching/team-skill-review`, Skill Scanner V1 v1.4.13) is used read-only as the reference and is not modified.

## What it does differently

- **Restores lost evidence**: CodeQL severities (V1 lost 100% of them), GHSA `MODERATE` labels, CVSS v3 scores, and alias ratings.
- **Automated investigation**: for each finding it checks path context, dependency scope from the lockfile, whether the version a fresh install selects is affected (live PyPI/npm plus OSV), whether the package is imported, duplicates and withdrawn advisories, and CISA KEV and OSV malicious-package records.
- **Deterministic four-way recommendation**: saved with a full per-finding ledger (`decision-v2.json`) and a plain summary (`decision-v2.md`).
- **Publication gate**: keeps V1's licence and integrity policy unchanged and adds a security gate. Unresolved material findings hold publication, and confirmed risks block it.
- **Coverage classified by cause**: "no lockfile" is handled by checking the declared dependencies, which is different from "analyzer failed".
- **Every finding ends in one evidence state**: confirmed risk, false positive, not applicable, or unresolved.
- **Exact dependency versions**: declared Python dependencies are resolved with `uv` from wheel metadata only (no build, no candidate code), including transitive packages.
- **Investigation packets**: every CodeQL data-flow source with its route handler, flow steps and guard hints, and npm dependency paths, so a reviewer starts from evidence.
- **Review ledger**: AI or human investigation can resolve items, but only with quoted source citations that the engine verifies, covering every data-flow source. Reviews can also add risks and cite user-applicable mitigations.

See [docs/COMPARISON.md](docs/COMPARISON.md), [docs/V1-REVIEW.md](docs/V1-REVIEW.md), [docs/DECISION-POLICY.md](docs/DECISION-POLICY.md) and [regression/RESULTS.md](regression/RESULTS.md).

## Use it without a terminal (GitHub web UI)

| Task | How |
|---|---|
| Scan a software repository | **Actions → V2 scan software program → Run workflow**: enter an ID like `scan-20261209-black-01`, the repo URL and an optional ref. Or add `requests/scan/<id>.json` with `{"repository_url": "https://github.com/owner/repo"}` using **Add file → Create new file**. |
| Scan one AI skill folder | **Actions → V2 scan AI skill → Run workflow** (repo URL, ref, folder containing SKILL.md). |
| Re-assess an existing V1 scan without rescanning | **Actions → V2 re-assess an existing V1 scan → Run workflow** with the V1 scan ID. V1 files are copied read-only, with Git blob checks. |
| Re-run tests and regression | **Actions → V2 tests and regression → Run workflow**. |
| Apply an evidence review | Add `reviews/<scan-id>/ledger.json` (**Add file → Create new file**). The **V2 apply review ledger** workflow verifies it and re-decides. |

Results are committed to `results/<scan-id>/`. Open `decision-v2.md` for the summary, or read the run's summary page.

## Safety properties

- Candidate repositories are checked out as data with `persist-credentials: false`, no submodules and no LFS. No candidate code, build, install hook or test is executed. CodeQL uses `build-mode: none`.
- Only official, pinned scanner tools are installed: CodeQL action, OSV-Scanner v2.7.1, and SkillSpector at the same commit as V1.
- This is a public test repository: nothing secret or internal belongs here. Public repos get free Actions minutes and free CodeQL.
- Free services only: GitHub Actions minutes, OSV.dev, PyPI/npm public registries and CISA KEV. No paid service is used.
- The workflows write only to this repository. They never publish releases or candidate source.

## Limitations

- Static evidence only. `probable_material` is a strong signal, not a demonstrated exploit, and data-flow alerts still need code review, through the ledger or a person.
- Dependency resolution targets Python 3.12 on Linux x86_64 at the time of the assessment; other platforms can resolve differently. If `uv` is unavailable, the engine falls back to the newest release the declared range allows and records that as a limitation.
- The review step needs an investigator (in this experiment, Claude in chat). Running it unattended in the cloud would need an LLM API key, which is a paid service.
- CVSS v4-only advisories rely on labels or aliases. One DeepTutor record stays unknown.
- Path context is heuristic and is recorded on every finding so it can be audited.
- CodeQL covers Python, JS/TS, Ruby, Java/Kotlin and C# in `build-mode: none`. Go, Rust and C/C++ are reported as coverage gaps.
