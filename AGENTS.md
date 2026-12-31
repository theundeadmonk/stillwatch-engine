# Stillwatch development workflow

Read this file at the start of a task. Keep it as the single source of
project instructions across tools. When resuming, check the working tree,
branch, base and current PR head. Distinguish completed work from pending
reviews. Never infer merge approval from an earlier PR.

## Roles and scope

- The project owner sets priorities, agrees on scope and approves merges.
- Use Claude Opus 5.6 at High effort for code entering the codebase,
  including permanent tests and fixes. Codex handles research, experiments,
  temporary test harnesses, verification, independent review and PR writing.
  Keep disposable experiments under ignored `target/`. Experiment approval
  does not authorize production implementation.
  If the requested model is unavailable, say so before substituting another.
- Agree on one small, testable outcome per branch. Start from current main
  for independent work. Keep unrelated changes out of the diff.
- Favor simple Rust, narrow interfaces and few dependencies. Protect privacy,
  safety and low idle resource usage. Keep inventory offline and local.
  Treat paths and metadata as untrusted. Never execute files to identify them.

## Before each research or development step

- State what decision the step could change or what user harm it could
  prevent. Check existing evidence first.
- Get read-only feedback from Claude Opus 5.6 at High effort before
  starting each step, including research-only steps. Ask whether the work
  is worth doing, what can be skipped and what result would be enough.
  Consider the feedback before proceeding. If unavailable, pause and
  report it. A plan review covering the step can also serve this purpose.
- Prioritize everyday use and consequential failures, including rare data
  loss or unauthorized access. Skip speculative variations that would
  leave the decision unchanged. Stop testing once the question is answered.
- This check does not replace the design or publication reviews below.

## Before implementation

1. Codex does the Windows-specific research, checks the relevant code and
   compares alternatives. Continue directly from research into design and
   independent review for the agreed scope without asking again, unless
   the owner explicitly asks to stop. Draft a plan with evidence, risks,
   open assumptions and acceptance tests for the agreed outcome.
2. Codex and Claude Opus 5.6 at High effort independently score the same
   plan out of 10 for Windows correctness, security, simplicity, resource
   use and testability. Opus reviews the supplied evidence read-only.
   Codex researches gaps, weighs objections and revises the plan as needed.
3. Allow at most three review rounds per plan, including the first review.
   Stop early only when both agree the same design is the best fit, each
   scores it at least 9/10 and no material blocker remains. Never average
   scores. Material revisions need another round within the same limit.
   If Opus 5.6 at High is unavailable or agreement is missing at the limit,
   stop and report the gaps to the owner. Do not start implementation.
4. The owner gives standing approval to implement the agreed scope once
   both reviewers independently rate the same plan at least 9/10, agree
   it is the best fit and find no material blocker. Report the plan and
   remaining uncertainties to the owner, then hand the plan and acceptance
   criteria to a separate Claude Opus 5.6 implementation session at High
   effort without asking again. Respect any explicit request to stop at
   research or design. Merges still require explicit owner approval.

This review supplements the independent code and security reviews below.

## Private knowledge base

- Keep planning reviews, scores and deliberations out of the knowledge base.
  Assess the resulting approved decisions separately.
- For every change or decision, including research and review outcomes,
  Codex assesses whether the private knowledge base needs an update. It is
  kept outside this repository. This file remains the workflow authority.
- Update when behavior, rationale, alternatives, risks, evidence, plans or
  delivery status change. Skip edits that add no lasting knowledge. At
  handoff, briefly report the decision and why. No separate skip log is needed.
- When an update is warranted, Codex supplies sanitized evidence to Gemini
  4 Neon at Medium effort, its sole author. If the model or knowledge base
  is unavailable, report the pending update and do not substitute another writer.
- Codex verifies accuracy, sources, status, links and privacy. Keep proposals
  distinct from merged work. Keep private notes and raw logs out of public
  commits, issues and PRs.

## Testing on the designated test host

- The owner gives standing approval for routine Stillwatch testing on the
  designated test host. Run tests for the agreed work without asking each
  time. This includes opt-in checks, controlled launches, Sandbox and
  performance comparisons, native release tests and reruns. This approval
  satisfies the test and elevation coordination steps below.
- Test the capabilities the build actually has. Launch and trace checks
  apply only to builds that support those features.
- Use normal privileges where possible and elevation only when needed. Limit
  tests to the agreed scope. Keep only privacy-safe results, counts and
  timings. Stop test processes, release owned traces and verify cleanup.
  Report failures or incomplete checks.
- This approval is specific to that host. Coordinate separately on other
  machines. It does not change implementation or merge approvals.
- Keep the host's identity, location and connection details out of this
  repository, commits, issues and PRs.

## Before publishing

1. Implement and prove the intended behavior locally. Keep permanent tests
   for realistic regressions and consequential risks. Avoid redundant cases.
2. Have a separate reviewer inspect the full diff and relevant callers for
   correctness, scope, unsafe Rust, resource use and unnecessary complexity.
   Validate findings. Ask Opus 5.6 at High for the smallest justified fixes.
   Stop when only nits remain.
3. For nontrivial changes, run Claude Code's built-in `/simplify` on the
   full branch diff. Review its edits independently for behavior changes.
4. Run Claude Code's `/security-review` against the full branch diff before
   publication. Check privilege boundaries, untrusted inputs, memory safety,
   data exposure and resource exhaustion. Validate findings and recheck fixes.
5. On the final candidate run the Windows CI commands locally with stable Rust.
   Check toolchain versions when local and hosted results differ.

   ```powershell
   cargo fmt --check
   cargo clippy --locked --all-targets -- -D warnings
   cargo test --locked
   cargo build --release --locked
   ```

6. For event processing changes, test actual launches on Windows and compare
   CPU, private memory, working set and handles against the previous build.
   On other hosts, coordinate elevation. Keep test logs under ignored
   `target/` and out of commits and PRs. Report unverified behavior.
7. **Run a final live test before every PR.** After all local reviews,
   fixes, checks and the release build are complete, run that exact release
   executable on a native Windows host as the last verification before
   pushing and opening the PR. On other hosts, coordinate elevation. Earlier
   runs, automated checks and Windows Sandbox results alone do not qualify.
   Verify the expected output, exit code and the behavior being changed. If
   the build monitors launches, also start Stillwatch, launch a known benign
   program and verify it is reported. If the build uses a trace session, stop
   Stillwatch and confirm it releases the session. Record the tested commit
   and a brief, privacy-safe result. If the candidate changes, repeat affected
   reviews and checks, rebuild and rerun the live test.
8. If the live test fails or cannot run, stop before publication and report
   the gap. Explain any unavailable tool or check. Never describe a skipped
   check or substitute review as completed.

## GitHub review and merge

- The owner gives standing approval to push the branch and open its PR once
  every step in "Before publishing" passes on the final commit and no
  material doubt remains. Do not ask again. Otherwise stop and report.
- Codex opens a focused PR against main with behavior, limits and evidence.
  Keep private machine details out of public descriptions and comments.
- Check Windows CI, Codex Code Review and Codex Security Review separately
  against the latest commit. If needed, request `@codex review` and
  `@codex security review` on the PR. Check review status and the security
  report when available. Silence alone does not confirm a clean review.
- Validate findings independently. Block on confirmed critical or high risks.
  Assess medium risks before merging. Keep sensitive details private.
  Repeat affected checks and reviews after changes.
- Report readiness and wait for explicit user approval. Never auto-merge.
  Squash merge the approved, reviewed commit only. Sync local main by
  fast-forward and verify the resulting commit and post-merge CI.

## Isolated build cleanup

- Check for leftover builds when resuming work. After each experiment or
  verification, record the commit, toolchain, results and any required
  binary hashes, then remove isolated Cargo outputs no longer needed.
  After post-merge CI passes, keep the new baseline and retire the old one.
- Keep shared `target/debug` and `target/release`, open PR builds, the
  latest merged baseline and anything needed for active work, comparisons,
  rollback or unresolved failures. Preserve sources, scripts, fixtures,
  logs, pins and other evidence. Store these outside disposable profiles.
- List candidates first. Remove only verified Cargo `debug` or `release`
  profiles nested inside this checkout's ignored `target/`. Recheck paths
  and contents before deletion. Skip links, junctions, locked or active
  files and anything uncertain. Never clear whole experiments or `target/`.
- Verify retained files and report space recovered and any exceptions.
