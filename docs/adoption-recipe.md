# Adoption Recipe

This demo is meant to be copied into a public repository and then adapted. Do
not copy local machine paths, generated private evidence, personal hook config,
or private repository examples.

## Preview the agent-guard starter plan

Before copying this full combined demo, evaluators can inspect
[agent-guard's preview-only starter plan](https://github.com/yui-stingray/agent-guard#start-with-a-reviewed-bootstrap).
The preview does not write files in the selected repository, though it may
populate external caches. It covers only agent-guard static starter files: it
does not install or configure agent-policy, and it does not reproduce this
combined demo. Continue with this recipe only after deciding to adopt both
layers.

## Copy These Files

Start with these files:

- `.agent-policy/policy.toml`
- `.agent-guard/api-policy.yaml`
- `.agent-guard/content-policy.yaml`
- `.agent-guard/context-policy.yaml`
- `.agent-guard/context-digest-policy.yaml`
- `.agent-guard/mcp-policy.yaml`
- `.agent-guard/path-policy.yaml`
- `.agent-guard/workflow-policy.yaml`
- `examples/evidence_consumer.py`
- `scripts/policy_event_contract.py`
- `scripts/policy_admit.py`
- `scripts/evidence_publication.py`
- `scripts/run_agent_guard_bounded.sh`
- `scripts/validate_policy_event.py`
- `scripts/run_demo.sh`
- `scripts/update_digests.py`
- `requirements/agent-safety-tools.txt`

Keep your repository's `README.md` and any existing instructions in its root
`AGENTS.md`. If `AGENTS.md` is missing, write instructions for your repository
using the demo's public `AGENTS.md` as a starting point. Document your
approval rules, secret handling, and the checks you use for local verification.
If you have no test suite yet, you can write “For local verification, run
the context check and verify digest coverage.” The updater reads both root
files. Add other agent context files to its pin list before checking coverage.

## Adapt Before Publishing

Replace the demo-specific values before linking the repository publicly:

- the repository identifier in `.agent-policy/policy.toml` and the default
  repository in `scripts/policy_admit.py`;
- public audit-event aliases passed as `--repo-alias` when raw repository names
  should not appear in evidence;
- the shared action-to-capability contract in
  `scripts/policy_event_contract.py`;
- wrapper argument handling and public-safe field normalization in
  `scripts/policy_admit.py`;
- the capability matrix in `.agent-policy/policy.toml`;
- content scan targets in `scripts/run_demo.sh` and scan rules in
  `.agent-guard/content-policy.yaml`;
- static MCP config risk labels in `.agent-guard/mcp-policy.yaml`;
- API allow/deny rules in `.agent-guard/api-policy.yaml`;
- path rules for local artifacts, generated outputs, and private fixtures.

## Toolkit Policy Integration Boundary

`yui-agent-policy` 0.1.18 extends the bounded example-hook contract by applying
Bash comment rules before tokenization and rejecting direct or
line-continuation-formed process substitutions. It retains the 0.1.17
hardening that fails closed when unresolved parameter expansion can become a
`wait` option or any argument of a recognized Git command, including global
options before its subcommand, and the 0.1.16 hardening for active output
redirection, ANSI-C quoted words, file-writing command heads such as `tee`,
and every Git
push or send-pack form without an explicit visible force option. Explicit
visible force forms remain `push.force`; the other modeled push and send-pack
forms map to `unknown`. It also retains the 0.1.15
hardening for callback-bearing and state-mutating builtins, xtrace/`PS4`
execution, shell and environment assignments, command-bearing Git environment
variables and program options, and path-qualified or unlisted command heads,
and the earlier hardening for dynamic Git argv and aliases, active glob/brace
expansion, `xargs`/`find -exec` argv generation, active arithmetic,
startup-sensitive shell state, and unmodeled shell-wrapper input. These
unresolved forms map to `unknown` and fail closed. The 0.1.12 generic overlap,
context, and brace-validation fixes remain available. This demo's wrapper
retains a
fixed-vocabulary preflight before `evaluate()` as an
integration boundary: it permits the intentional current policy names and every
`ACTION_CAPABILITIES` value, rejects unknown keys such as `wirte`, and rejects
differing modes where the same repo, capability, and overlapping ownership
scopes would be order dependent. It preserves identical duplicates and disjoint
`internal` and `external` rules. Do not require each allowed capability to be
declared; omission can intentionally use `default_mode`. Adapt this fixed
vocabulary with `scripts/policy_admit.py` and the policy/action contract, but do
not treat it as a generic library replacement.

## First Verification Pass

Add `.venv/`, `.pytest_cache/`, and `__pycache__/` to `.gitignore`.
Run the commands from the target repository root. The lock targets CPython
3.12 on GitHub-hosted Ubuntu Linux x86_64. The wrapper requires GNU `timeout`.

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements/agent-safety-tools.txt
```

For another platform, verify its dependencies and generate a separate hash
lock and CI job before claiming support.

Run these checks locally. Replace `example-org/example-project` with the
internal repository identifier in your policy. With the sample capability
matrix, the admission command returns `auto_allow` for `read`.

```bash
python scripts/policy_admit.py --action read_docs --repo example-org/example-project --ownership-class internal
python3 scripts/update_digests.py
agent-guard digest check --root . --policy .agent-guard/context-digest-policy.yaml
PYTHON="$(command -v python)" bash scripts/run_agent_guard_bounded.sh python -m agent_guard.cli context check --root . --policy .agent-guard/context-policy.yaml --json
PYTHON="$(command -v python)" bash scripts/run_agent_guard_bounded.sh python -m agent_guard.cli context lock --root . --policy .agent-guard/context-policy.yaml --check --digest-policy .agent-guard/context-digest-policy.yaml --json
```

This pass verifies one admission decision, the file digests, and the
discovered agent instructions and their digest coverage. You can run it
without a GitHub Actions workflow.

## Run the Full Evidence Demo

The full demo validates a workflow file even when run locally. The
`recommended` profile checks the root README for guard commands and the agent
instructions for approval rules, secret handling, and local verification.
Run locally first. On GitHub, the sample workflow can run on pushes to
`main` and on pull requests once Actions is enabled.

1. Append the static guard command block from
   [the demo's local verification instructions](../README.md#local-verification)
   to your root `README.md`. Keep the complete block from `agent-guard() {`
   through `unset -f agent-guard`.
2. Copy the demo's `.github/workflows/ci.yml`. Adapt the branch and test
   settings and keep the required paths and commands in
   `.agent-guard/workflow-policy.yaml` aligned with the workflow. Keep
   read-only repository permissions and the isolated `python -I -m
   agent_guard.cli` surface inventory command.
3. Update the internal repository identifier and public audit-event alias in
   `scripts/run_demo.sh`. If you changed the sample capability matrix, keep
   the runner's expected decisions aligned with your reviewed policy.

The local publisher stages from an existing Git commit. Make an initial commit
if the target repository has none. From the activated environment, regenerate
the pins after editing the README, runner, workflow policy, or other pinned
files. The demo and both consumers can run before you add a test suite.

```bash
python3 scripts/update_digests.py
PYTHON="$(command -v python)" bash scripts/run_demo.sh
python scripts/validate_policy_event.py .agent-policy/evidence/policy-admission-event.json
python scripts/evidence_publication.py consume --repo . --consumer example
python scripts/evidence_publication.py consume --repo . --consumer packaged
```

For CI, run `python -m pytest -q`
after adding or adapting the target repository's tests. Stage the reviewed
repository changes, including the tests and workflow, that will run in CI.
The report inventories evidence files in the Git index, so staging the first
bundle can change the next report. Review and stage the three generated files,
then run the demo again.

```bash
git add -- .agent-guard/evidence/agent-guard-report.json \
  .agent-guard/evidence/agent-guard-evidence-pack.json \
  .agent-policy/evidence/policy-admission-event.json
PYTHON="$(command -v python)" bash scripts/run_demo.sh
```

Review and stage the refreshed files with the same `git add` command. Run the
demo again and compare the files with the index, as CI does.

```bash
PYTHON="$(command -v python)" bash scripts/run_demo.sh
git diff --exit-code -- .agent-guard/evidence/agent-guard-report.json \
  .agent-guard/evidence/agent-guard-evidence-pack.json \
  .agent-policy/evidence/policy-admission-event.json
```

If the diff reports changes, review and restage the files and repeat the check.
Commit the reviewed evidence once the diff is empty.

`agent-guard` 0.3.10 retains v2
audit-event path binding and independently bounds context scans, including
custom context-policy regular expressions. It also fails closed on
meaning-changing workflow option overrides, hostile Git inspection state,
unbounded inventory or transform inputs, self-authorizing inline suppressions,
and inconsistent evidence component sections. Since 0.3.9, the guard also
requires isolated Python module launchers for workflow evidence, binds report
outputs against link traversal, and rejects duplicate constructed YAML keys.
As a repository-local defense in depth, the demo retains a 12-second external
supervisor around context check, context inventory, surface inventory, context
lock, drift check, report, and evidence-pack manifest. This does not claim a
fix in the installed package; review repository policy changes before
execution.

`bash scripts/run_demo.sh` is the documented end-to-end publisher. It invokes
`scripts/evidence_publication.py run --repo .`, the internal publishing path
that also mutates the three fixed evidence paths. The internal publisher
generates and validates a complete candidate in sibling staging, then publishes
under an advisory writer lock with a durable rollback journal. The commit
decision is linearized while SIGINT and SIGTERM are blocked immediately before
journal removal and directory sync. A request observed before that decision
rolls back; one delivered after it may return an interrupted status with the
new complete bundle committed. The next runner or snapshot consumer
automatically rolls back an earlier interrupted transaction.
Keep the implementation and tests aligned with the normative
[`evidence publication protocol`](evidence-publication-protocol.md), including
its journal schema, sync ordering, commit linearization, and fault-injection
acceptance criteria.

Use the two `evidence_publication.py consume` commands above in a writable
cooperating checkout. `consume` takes a nonblocking publication lock and fails
fast while a writer or another snapshot consumer owns it, so callers retry
after the lock owner exits. After acquiring the lock, it recovers any pending
transaction and copies report, manifest, and event into one private snapshot
before validation.

For an immutable or read-only bundle, direct validation is appropriate only
when no publisher can mutate the bundle concurrently. Validate it with both
consumers using the report positional argument and the existing
`--evidence-dir`, `--agent-policy-audit-event`, and
`--agent-policy-audit-event-profile` arguments:

```bash
python examples/evidence_consumer.py \
  --repo-root . \
  --evidence-dir .agent-guard/evidence \
  --agent-policy-audit-event .agent-policy/evidence/policy-admission-event.json \
  --agent-policy-audit-event-profile agent-guard.public_agent_policy_audit_event.v1 \
  .agent-guard/evidence/agent-guard-report.json
python -m agent_guard.consumer \
  --repo-root . \
  --evidence-dir .agent-guard/evidence \
  --agent-policy-audit-event .agent-policy/evidence/policy-admission-event.json \
  --agent-policy-audit-event-profile agent-guard.public_agent_policy_audit_event.v1 \
  .agent-guard/evidence/agent-guard-report.json
```

The three fixed files are still not one portable atomic filesystem object.
Direct readers that bypass the helper can observe a transient mixed set and
must not treat raw reads as completed publication. Crash-consistency is tested
only for the documented Ubuntu Linux local-filesystem target and relies on its
`flock`, `fsync`, and atomic rename semantics. Safe staged-process cleanup also
requires Linux `/proc` and the `pidfd_open` and `pidfd_send_signal` system
calls. No equivalent durability or process-cleanup guarantee is claimed for
NFS, Windows, macOS, container volumes, older kernels without pidfds, or
storage that does not honor those filesystem semantics.
Stale-stage recovery signals a recorded child session only when it can pin the
matching leader identity. If the leader has disappeared while executable
members remain, the helper preserves the stage and fails closed instead of
trusting a reusable numeric session ID; retry after those processes exit or
inspect the local state before removing it.
The staging helper supports ordinary repositories and linked Git worktrees. It
rejects Git submodules; adapt and test the snapshot protocol before adopting it
in a repository that uses submodules.
Its advisory lock coordinates cooperating helper processes, not a hostile
same-user process that ignores the lock or directly modifies repository files.

## Bound Audit Events

`agent-guard` 0.3.10 continues to emit report and evidence-pack manifest v2
artifacts, retaining v2 audit-event path binding when the report and manifest
producer receive the same repository-relative audit event path and the recognized
`agent-guard.public_agent_policy_audit_event.v1` profile. The v2 entry binds
canonical JSON content with sanitized digest metadata; it does not embed the
raw event body.

Version 0.3.10 requires canonical unpadded base32 for the audit-event digest.
Pass that same path and profile to both consumers with `--repo-root .`.
Both consumers verify supplied event content and profile. With `--repo-root`,
they also verify the canonical repository-relative event location.
Consumers fail closed on content substitution, wrong profiles, wrong
event locations when
given `--repo-root`, report/manifest mismatch, and missing, extra, or
count-mismatched evidence. Do not duplicate guard validation in this recipe.
The generic
`agent-policy.audit_event.v1.1` schema is not the profile recognized by
`agent-guard` 0.3.10. Keep this demo's stricter public-artifact event contract.
Neither event profile records the installed `yui-agent-policy` package version. The
hash-locked environment plus CI regeneration establish process-level version
provenance; consumers must not infer a producer version from the standalone
event or evidence-pack binding.

## Do Not Copy

Do not copy or publish:

- `.venv`, `.pytest_cache`, `__pycache__`, local logs, or local databases;
- `.env*` files, private keys, tokens, or credentials;
- private corpora, bypass corpora, red-team transcripts, or personal notes;
- generated evidence from a private repository unless it has been reviewed and
  is known to be sanitized;
- `agent-policy` audit events created without the required public-safe
  `--repo-alias`;
- raw per-scanner JSON from a private repository unless a maintainer has
  reviewed that exact output;
- hook config with personal absolute paths.

The committed demo evidence is generated for this public-safe repository. Treat
it as a shape example, not proof that another repository is safe.

## What Maintainers Should Review

For each pull request that changes agent instructions, policy files, wrapper
logic, or CI guard commands, review:

- the `agent-policy` runtime admission decision or audit event;
- the public audit-event schema validation result;
- the `agent-guard` context inventory and context lock coverage;
- the `agent-guard` surface inventory v2 embedded in the report and the
  matching evidence-pack manifest, including a sanitized `agent-policy`
  audit-event content binding;
- the recommended-profile conformance result;
- digest drift for pinned safety-critical files;
- workflow drift for required guard commands;
- whether the evidence omits raw prompts, snippets, hash values, secrets, and
  local paths.

This recipe is deliberately narrow. It does not add an LLM reviewer, issue
triage bot, model router, broad secret scanner, agent execution UI, MCP runtime
security layer, live OAuth validator, MCP tool-poisoning detector, or governance
framework.
