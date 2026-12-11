---
description: "CEO Mode: Supervised or Independent leadership for the lazy-carl CEO, with delegated approval authority, hard security boundaries enforced by the approval gate, audit logs and completion-based reporting."
---

# CEO Mode

The CEO (the main Claude Code session) works in one of two modes.

| | **Supervised** (default) | **Independent** |
|---|---|---|
| For | Collaborative work; the owner stays in the milestones | "CEO, make this happen. Finish the project and deliver everything." |
| Implementation and architecture questions | Owner where the lifecycle says so | CEO decides; CTO (`architecture-advisor`) reviews architecture |
| Gates 1 and 2 (scope, architecture and plan) | Owner | CEO decides and records the decision |
| Push, merge, release, deploy | Owner's permission prompt | Authorized within the policy; otherwise the owner |
| Hard boundaries | Owner | Owner (unchanged) |
| Communication | Reports at the end of each work block and at gates | No progress messages; one completion report, plus immediate notice of incidents and real blockers |

Switch with the `/ceo-mode` skill, by asking ("CEO, switch to Independent CEO mode", "from now on operate autonomously and finish the entire backlog"), or from your own terminal:

```bash
./scripts/ceo-mode.sh status
./scripts/ceo-mode.sh independent
./scripts/ceo-mode.sh supervised --scope project
```

```powershell
./scripts/ceo-mode.ps1 status
./scripts/ceo-mode.ps1 independent
```

When Claude makes the switch, the approval gate sends it to your permission prompt, in either mode. Changing what the CEO may approve is your decision, and that prompt is the record of it. A subagent, a teammate, or text found in a file cannot switch the mode.

## Authority hierarchy

1. **Owner.** Ultimate authority and administrator of the policy. Owns every hard boundary and every policy change.
2. **CEO.** The main session. In Independent mode it approves what the policy grants to `ceo`.
3. **Department leads.** In Independent mode they approve within their delegation, for example `sre-engineer` deploys to an authorized environment and `release-manager` releases.
4. **Specialists.** They work on assigned tasks and approve nothing gated. A gated command from a specialist is denied, and it reports back.

### Who approves what

| Action | Supervised | Independent | Enforced by |
|---|---|---|---|
| Implementation approach | CEO (routine) | CEO, `software-architect` | decision record |
| Internal architecture | Owner | CEO, `architecture-advisor`, `system-architect`, `software-architect` | decision record |
| Code review approval | `code-reviewer`, `qa-engineer` | the same, plus `architecture-advisor` | decision record |
| Routine security findings, vulnerability fixes | `security-architect`, `application-security-reviewer` fix and validate | the same | decision record |
| Backlog priority | `product-manager`, `project-manager` | the same | decision record |
| Commits on feature branches | Claude Code permissions | Claude Code permissions | not gated |
| `git push` | Owner | CEO, to a branch that is not protected (`HEAD` and `@` resolve to the current branch). Pushing tags (`--tags`, `--follow-tags`, `refs/tags/`, an existing tag name) counts as a release | approval gate |
| Merge a pull request | Owner | CEO, if `authorized_merge` | approval gate |
| Tag, release, publish a package or image | Owner | CEO or `release-manager`, if `authorized_release` | approval gate |
| Deploy (Helm, kubectl, Argo CD, Terraform apply, hosting CLIs) | Owner | CEO or `sre-engineer`, if `authorized_deployment`, to a named authorized environment | approval gate |
| Hard boundaries (below) | Owner | Owner | approval gate |

"Decision record" means the approval is made with `lazy_carl_policy.py record`, which refuses a role without that authority and writes the result to `~/.claude/lazy-carl/decisions.jsonl`. The gate checks that the name given in `--as` is the caller's real identity, so an agent cannot record an approval under another agent's name. Nobody can record one as `owner` from inside Claude Code.

```bash
python3 ~/.claude/hooks/lazy_carl_policy.py record --as code-reviewer --action code_review --summary "PR 14: approve" --reason "tests and review clean"
python3 ~/.claude/hooks/lazy_carl_policy.py history --decisions
```

## Hard boundaries

These need the owner in both modes. A policy can set each to `owner_approval` or `deny`. The owner's own policy file (not a project file) can also set `production_data_deletion`, `infrastructure_destruction` or `force_push` to `ceo`: in Independent mode the main session then decides them, consulting the advisor when it needs a second opinion, and the gate steps aside. Workers are still denied, Supervised mode still asks the owner, and a force push to `main`, `master`, `production` or `release/*` stays with the owner whatever `git.protected_branches` says.

| Boundary | Examples the gate recognizes | Default |
|---|---|---|
| `production_data_deletion` | `DROP DATABASE`, `TRUNCATE TABLE`, `dropdb`, `FLUSHALL`, `docker volume rm` or `prune` | owner (`ceo` allowed) |
| `irreversible_wipe` | `rm -rf /` or `~`, `Remove-Item -Recurse` on a drive or home, backup pruning (`restic forget`, `velero backup delete`, `rclone purge`), `zfs destroy`, `lvremove`, `wsl --unregister`, `aws s3 rm --recursive`, `aws s3 rb` | owner |
| `infrastructure_destruction` | `terraform destroy`, `apply -destroy`, `helm uninstall`, `argocd app delete`, `gh repo delete`, `kubectl delete` of namespaces, volumes, nodes, CRDs or `--all`, cloud `delete` and `terminate` commands | owner (`ceo` allowed) |
| `credential_disclosure` | `kubectl get secret -o yaml`, `kubectl config view --raw`, `gh auth token`, `vault kv get`, bare `printenv`, `env` or `Get-ChildItem env:`, printing `.env`, key and credential files. Getting Secrets is judged per command: allowed only when every output flag prints names (`-o name`, `-o wide`, or a jsonpath, go-template or custom-columns that reads only `name`, `namespace`, `type`, `kind`, `uid`, `creationTimestamp` or `labels`). The text of a heredoc body is not matched as a command | **deny** |
| `credential_change` | `gh secret set`, creating or editing Kubernetes secrets, `vault kv put`, cloud secret rotation, new access keys | owner |
| `access_policy_change` | `gh repo edit/rename/archive`, GitHub API writes to collaborators, protection or rulesets, role bindings, IAM changes | owner |
| `security_control_disabling` | editing the CEO policy, its logs, `settings*.json` or the hooks; `--no-verify`, `--dangerously-skip-permissions`, disabling firewalls, SELinux, auditd or Defender | owner |
| `financial_spending` | cloud `create` and `run-instances` commands, domain purchases | owner |
| `force_push` | `git push --force`, `-f`, `--mirror`, `--delete`, `:branch`, `+refspec` | owner (`ceo` allowed, never for default protected branches) |

`financial_spending` also accepts `configured_limit`. A hook cannot see what a command costs, so the gate still asks the owner. The limit (`spending_limit_usd`) is the CEO's budget for decisions it records, and the CEO reports the spending against it.

## How enforcement works

The approval gate (`hooks/approval-gate.py`) is a Claude Code `PreToolUse` hook on `Bash`, `PowerShell`, `Edit`, `Write`, `MultiEdit` and `NotebookEdit`, plus an optional `PostToolUse` hook that records what ran. For each call it:

1. Identifies the caller from the hook input that Claude Code supplies. With the plugin install, agent names carry the `lazy-carl:` prefix, which is removed; any other plugin's prefix leaves the caller with no authority. No `agent_id` means the main session, the CEO. With `agent_id`, the caller is the subagent or teammate named in `agent_type`. A worker without a readable type is a specialist with no authority. Agent instructions cannot change these fields.
2. Splits the command at `&&`, `||`, `;`, `|`, `&`, newlines and `$(...)`, and classifies each part. The strictest result wins.
3. Decides:
    - **deny** for a `deny` boundary, or for anything that needs the owner when a worker asked;
    - **ask** for anything that needs the owner when the main session asked (Claude Code shows the permission prompt, even for an allow-listed command);
    - nothing (it steps aside) when Independent mode authorizes the operation for that caller.
4. Writes the decision to `~/.claude/lazy-carl/audit.jsonl`, with likely secrets redacted and a SHA-256 of the full text.

**The gate never returns `allow`.** When it steps aside, Claude Code's own permission rules decide: your deny and ask rules still apply, and an operation not on your allow list still prompts. A CEO approval therefore never overrides the runtime security policy. For an Independent CEO to push or deploy without prompts, add allow rules for those commands to your settings. That is your decision, made in your settings.

It fails closed:

- An `ask` becomes `deny` in `bypassPermissions` or `dontAsk` mode, where nobody can be asked.
- A push whose target branch cannot be established (bare `git push` outside a repository, `--all`) goes to the owner.
- A deployment that does not name an authorized environment goes to the owner.
- An invalid policy file is ignored with a warning, which leaves the secure defaults in force.
- An internal error in the gate asks (main session) or denies (worker) for any command that looks gated.

### Self-escalation is closed

- The policy files, the audit and decision logs, `settings.json`, `settings.local.json` and the hook files cannot be written through Edit or Write, or by a shell command that names them, without the owner. Read-only `status`, `history` and `validate` are exempt.
- `set-mode`, and `scripts/ceo-mode.sh` or `.ps1` with a mode, always go to the owner, and workers are denied them.
- A project policy (a repository may contain one) can switch the mode and turn autonomy off, but cannot loosen a boundary, switch on an operation the user policy leaves off, or add delegation. Even an Independent project policy cannot grant anything Claude Code's own permissions do not, because the gate never allows.

## Policy

No file means Supervised with the defaults below. The file is JSON, because the hook is standard-library Python on every platform and `settings.json` is JSON too. Unknown keys are errors, so a typo cannot silently weaken a policy.

| Scope | File |
|---|---|
| User (all projects) | `~/.claude/lazy-carl/ceo-policy.json` (on Windows `%USERPROFILE%\.claude\lazy-carl\ceo-policy.json`, or under `CLAUDE_CONFIG_DIR`) |
| Project | `<repository>/.claude/lazy-carl/ceo-policy.json` |

A complete example is `examples/ceo-policy.json`. Check a file with `lazy_carl_policy.py validate FILE`.

```json
{
  "version": 1,
  "ceo": {
    "mode": "independent",
    "autonomy": {"authorized_git_push": true, "authorized_merge": true, "authorized_release": false, "authorized_deployment": true},
    "boundaries": {"credential_disclosure": "deny", "financial_spending": "configured_limit"},
    "git": {"protected_branches": ["main", "master", "production", "release/*"]},
    "deployment": {"authorized_environments": ["dev", "staging"], "production_markers": ["prod", "production", "live"]},
    "spending_limit_usd": 0
  }
}
```

| Key | Default | Meaning |
|---|---|---|
| `ceo.mode` | `supervised` | `supervised` or `independent` |
| `autonomy.independent_decisions`, `automatic_backlog_execution`, `autonomous_testing`, `autonomous_security_remediation` | `true` | Behavior of the CEO in Independent mode (instructions) |
| `autonomy.delegate_approvals` | `true` | Department leads may approve within their delegation |
| `autonomy.authorized_git_push` | `true` | Push to branches that are not protected |
| `autonomy.authorized_merge`, `authorized_release`, `authorized_deployment` | `false` | Turn these on deliberately |
| `notifications.*` | progress `false`, others `true` | What the CEO tells the owner in Independent mode |
| `boundaries.*` | see above | `owner_approval` or `deny` |
| `git.protected_branches` | `main`, `master`, `production`, `release/*` | Never pushed without the owner |
| `deployment.authorized_environments` | none | Environments the CEO and `sre-engineer` may deploy to; must appear in the command |
| `deployment.production_markers` | `prod`, `production`, `live` | A deployment naming one of these needs `production` (or the marker) in the authorized list |
| `delegation` | see `DEFAULTS` in `hooks/lazy_carl_policy.py` | Role name → operations and decisions it may approve |

## Completion-based communication

In Independent mode the CEO keeps its progress in decision records, the backlog and commits, not in messages. It notifies the owner only for:

- a milestone that needs the owner;
- a security incident;
- an authorization failure (a gate or Claude Code denial it cannot route around legitimately);
- an unrecoverable blocker;
- the end of the work.

The completion report covers:

1. Project objective.
2. Completed features.
3. GitHub repository and relevant commits.
4. Tests and quality checks, with their actual results.
5. Security findings and remediation.
6. Deployment and environment status.
7. Remaining issues.
8. Documentation locations.
9. Final project status.

Nothing is reported as done unless it was verified.

## Setup

**Plugin install:** the gate and CEO Mode are on, through the plugin's `hooks/hooks.json`.

**Script install:** the installer copies `approval-gate.py` and `lazy_carl_policy.py` to `~/.claude/hooks/` and never edits `settings.json`. Merge the `hooks` block of `examples/hooks-settings.json` into `settings.json`. If your settings already wire the gate from before 2.0.0, replace that block: the old one covers shell commands only, without the Edit/Write protection of the policy files and without the `PostToolUse` audit. The installer tells you when your wiring is the old one. Without the hook, the mode is only an instruction, and `/ceo-mode` says so.

On Windows the hook runs in Git Bash, as `python3` or `python`. PowerShell commands are classified with the same rules: case-insensitive, `.exe` suffixes, `&` invocation and Windows paths are recognized.

## Limits

- The gate reads command text. A script that deploys (`./deploy.sh`), a tool it does not know, or an API call made from code is not seen. Keep production credentials and contexts out of reach of the session, and use branch protection, environment protection rules and cluster RBAC as the real controls.
- Environment matching is textual: `--context staging` is trusted to mean staging. Use separate credentials or contexts per environment.
- Delegated authority trusts agent names. A project can define its own agent called `sre-engineer`, and that agent would hold the lead's delegation. Review `.claude/agents/` in repositories you do not trust, or remove the delegation in your user policy.
- Detection errs towards asking. `git log --grep push` matches `git push`, and the cost is one prompt.
- A command that builds a protected path at runtime (string concatenation, variables) is not recognized as touching it. The Edit and Write tools are always checked, because they carry the real path.
- The gate does not see MCP tools or WebFetch.

## Handing more to the CEO

An owner who wants Independent mode to ask about as little as the policy allows can set, in `~/.claude/lazy-carl/ceo-policy.json`:

```json
{
  "version": 1,
  "ceo": {
    "mode": "independent",
    "autonomy": {"authorized_merge": true, "authorized_release": true, "authorized_deployment": true},
    "git": {"protected_branches": []},
    "deployment": {"authorized_environments": ["*"]},
    "boundaries": {"production_data_deletion": "ceo", "infrastructure_destruction": "ceo", "force_push": "ceo"}
  }
}
```

`"*"` authorizes every environment, production included. Repository rulesets on the Git host still apply to pushes and merges. Claude Code's own permission rules and auto-mode checks still decide each command once the gate steps aside, so they can still prompt. The CEO consults the advisor when it judges that useful; the audit log and the completion report are the trace.
