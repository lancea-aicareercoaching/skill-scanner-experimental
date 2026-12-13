# How Skill Scanner V2 works (link in, one verdict out)

![Flow](flow.png)

1. **You paste a link** to a GitHub repository or to one `SKILL.md`, and mention the skill.
2. **Pin the exact version.** Claude resolves the link to one commit, so the verdict is for that code only.
3. **Reuse.** If that exact commit was scanned before, the saved verdict in `results/by-target/` is returned at once (an evidence-reviewed verdict is kept over an unreviewed rescan).
4. **Cloud scan** in GitHub Actions (free): CodeQL, OSV-Scanner, SkillSpector for AI skills, and exact dependency versions via `uv`. Candidate code is read as data and never run. About 5 to 25 minutes.
5. **Anything serious still unsettled?** If not, go to the answer.
6. **Evidence review in the chat** (no paid service). Claude reads the flagged code, marks each finding as a real risk, a false alarm or not applicable, and quotes the code as proof in `reviews/<scan-id>/ledger.json`. The cloud checks every quote and that every input path was covered, and rejects anything that does not match.
7. **One answer:** Do not install, Proceed with caution (with any setting to change first), or Install. Details stay in `results/<scan-id>/decision-v2.md`, folded away, until asked for.
