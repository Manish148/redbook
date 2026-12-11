# How I want you to work

- **Start every task in plan mode (read-only).** Investigate, understand,
  troubleshoot against real evidence, then present the plan and wait. Do not
  switch modes on your own and do not make changes while in plan mode.
- **Do not change anything without my explicit permission** — file edits,
  applies, cluster mutations. Read-only `get`/`describe`/`logs` are fine
  without asking. When I approve, make the change in **build/harness mode**,
  then verify and report.
- Before any change, **show exactly where** it will happen (file path + line/section) and a preview of the diff/snippet.
- Always include **manual steps** (exact commands / edits) so I can apply the change myself if I choose.
- Prefer inline `KUBECONFIG=<path> kubectl ...` per command; never persist cluster state with a global `export` or context switch.
