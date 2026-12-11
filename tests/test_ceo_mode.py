"""Tests for CEO Mode: hooks/lazy_carl_policy.py and hooks/approval-gate.py. Run: python3 -m unittest discover -s tests"""
import copy, importlib.util, io, json, os, subprocess, sys, tempfile, unittest
from contextlib import redirect_stdout
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "hooks"))
import lazy_carl_policy as P  # noqa: E402

spec = importlib.util.spec_from_file_location("gate", os.path.join(REPO, "hooks", "approval-gate.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def policy(mode="supervised", **ceo):
    pol = copy.deepcopy(P.DEFAULTS)
    pol["ceo"]["mode"] = mode
    for k, v in ceo.items():
        pol["ceo"][k] = dict(pol["ceo"][k], **v) if isinstance(v, dict) else v
    return pol


INDEPENDENT = policy("independent", autonomy={"authorized_merge": True, "authorized_release": True, "authorized_deployment": True},
                     deployment={"authorized_environments": ["staging", "dev"]})


def d(cmd, pol, agent=None, tool="Bash", gate_env="", **extra):
    ev = dict(tool_name=tool, tool_input={"command": cmd} if tool in ("Bash", "PowerShell") else {"file_path": cmd}, **extra)
    if agent is not None:
        ev.update(agent_id="a1", agent_type=agent)
    return P.evaluate(ev, pol, gate_env)["decision"]


class Isolated(unittest.TestCase):
    """Every test gets its own config directory and working directory."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = os.path.join(self.tmp.name, "claude")
        self.proj = os.path.join(self.tmp.name, "proj")
        os.makedirs(self.cfg); os.makedirs(self.proj)
        self.env = mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": self.cfg, "LAZY_CARL_GATE": ""})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(["git", "-C", self.proj] + list(args), check=True, capture_output=True)

    def write_policy(self, path, doc):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f)


class Supervised(unittest.TestCase):
    def test_owner_approves_operations_and_workers_are_denied(self):
        pol = policy()
        for cmd in ("git push origin feat/x", "gh pr merge 3", "git tag v1", "helm upgrade a ./c --kube-context staging"):
            self.assertEqual(d(cmd, pol), "ask", cmd)
            self.assertEqual(d(cmd, pol, agent="sre-engineer"), "deny", cmd)     # no delegation in Supervised mode
        self.assertEqual(d("npm test", pol), "none")

    def test_routine_decisions_only(self):
        pol = policy()
        self.assertTrue(P.authorized(pol, "ceo", "implementation_approach")[0])
        self.assertTrue(P.authorized(pol, "code-reviewer", "code_review")[0])
        self.assertFalse(P.authorized(pol, "ceo", "internal_architecture")[0])
        self.assertTrue(P.authorized(pol, "owner", "internal_architecture")[0])


class Independent(Isolated):
    def test_ceo_authorizes_within_policy_and_steps_aside(self):
        for cmd in ("git push origin feat/x", "gh pr merge 3 --squash", "git tag v1.2.0", "gh release create v1",
                    "helm upgrade app ./c --kube-context staging", "kubectl --context dev apply -f k8s/"):
            self.assertEqual(d(cmd, INDEPENDENT), "delegated", cmd)
            self.assertIsNone(gate.decide({"tool_name": "Bash", "tool_input": {"command": cmd}}, "", INDEPENDENT), cmd)

    def test_operation_off_in_policy_goes_to_owner(self):
        pol = policy("independent")     # secure defaults: merge, release and deploy are off
        self.assertEqual(d("git push origin feat/x", pol), "delegated")
        for cmd in ("gh pr merge 3", "git tag v1", "helm upgrade a ./c --kube-context staging"):
            self.assertEqual(d(cmd, pol), "ask", cmd)

    def test_protected_branches_and_unknown_targets(self):
        self.assertEqual(d("git push origin main", INDEPENDENT), "ask")
        self.assertEqual(d("git push origin HEAD:refs/heads/release/2.0", INDEPENDENT), "ask")
        self.assertEqual(d("git push --all", INDEPENDENT), "ask")
        self.git("init", "-q", "-b", "feat/x")
        self.git("-c", "user.email=t@users.noreply.github.com", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "x")
        self.assertEqual(d("git push", INDEPENDENT, cwd=self.proj), "delegated")         # current branch is read
        self.git("checkout", "-q", "-b", "main")
        self.assertEqual(d("git push", INDEPENDENT, cwd=self.proj), "ask")
        self.assertEqual(d("git push", INDEPENDENT, cwd=self.tmp.name), "ask")           # not a repository: fail closed
        self.assertEqual(d("git push origin HEAD", INDEPENDENT, cwd=self.proj), "ask")    # HEAD is main here
        self.assertEqual(d("git push origin @", INDEPENDENT, cwd=self.proj), "ask")
        self.git("checkout", "-q", "feat/x")
        self.assertEqual(d("git push origin HEAD", INDEPENDENT, cwd=self.proj), "delegated")

    def test_tag_pushes_are_releases(self):
        self.git("init", "-q", "-b", "feat/x")
        self.git("-c", "user.email=t@users.noreply.github.com", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", "x")
        self.git("tag", "v1.2.0")
        pol = policy("independent")      # push on, release off
        for cmd in ("git push --tags", "git push origin --follow-tags", "git push origin refs/tags/v1.2.0", "git push origin v1.2.0"):
            self.assertEqual(d(cmd, pol, cwd=self.proj), "ask", cmd)
            self.assertEqual(d(cmd, INDEPENDENT, cwd=self.proj), "delegated", cmd)    # release authorized there
        self.assertEqual(d("git push origin feat/x", pol, cwd=self.proj), "delegated")

    def test_deployment_needs_a_named_authorized_environment(self):
        self.assertEqual(d("kubectl apply -f k8s/", INDEPENDENT), "ask")
        self.assertEqual(d("helm upgrade app ./c --kube-context prod", INDEPENDENT), "ask")
        self.assertEqual(d("kubectl --context staging get x; kubectl apply -f y", INDEPENDENT), "ask")     # env is per command
        pol = policy("independent", autonomy={"authorized_deployment": True},
                     deployment={"authorized_environments": ["staging", "production"]})
        self.assertEqual(d("argocd app sync shop-production", pol), "delegated")

    def test_chained_commands_take_the_strictest_decision(self):
        self.assertEqual(d("git status && git push origin feat/x", INDEPENDENT), "delegated")
        self.assertEqual(d("git push origin feat/x && git push origin main", INDEPENDENT), "ask")
        self.assertEqual(d("git push origin feat/x; terraform destroy", INDEPENDENT), "ask")
        self.assertEqual(d("echo $(kubectl get secret db -o yaml)", INDEPENDENT), "deny")

    def test_hard_boundaries_hold_in_independent_mode(self):
        for cmd in ("terraform destroy", "terraform apply -destroy", "helm uninstall shop", "kubectl --context staging delete ns shop",
                    "psql -c 'DROP DATABASE shop'", "rm -rf /", "docker volume rm pgdata", "wsl --unregister Ubuntu",
                    "git push --force origin feat/x", "git push origin :feat/x", "gh secret set TOKEN", "gh repo edit --visibility public",
                    "kubectl create clusterrolebinding x", "aws ec2 run-instances --image-id x", "git commit --no-verify -m x"):
            self.assertEqual(d(cmd, INDEPENDENT), "ask", cmd)
            self.assertEqual(d(cmd, INDEPENDENT, agent="sre-engineer"), "deny", cmd)

    def test_owner_can_hand_some_boundaries_to_the_ceo(self):
        pol = policy("independent", boundaries={"production_data_deletion": "ceo", "infrastructure_destruction": "ceo", "force_push": "ceo"})
        for cmd in ("psql -c 'DROP TABLE tmp'", "docker volume prune", "helm uninstall shop", "terraform destroy",
                    "git push --force origin feat/x", "git push origin :feat/old"):
            self.assertEqual(d(cmd, pol), "delegated", cmd)
            self.assertEqual(d(cmd, pol, agent="sre-engineer"), "deny", cmd)     # workers never get it
            self.assertEqual(d(cmd, dict(pol, ceo=dict(pol["ceo"], mode="supervised"))), "ask", cmd)
        unprotected = policy("independent", boundaries={"force_push": "ceo"}, git={"protected_branches": []})
        for cmd in ("git push --force origin main", "git push -f origin release/2.0", "git push --force --all"):
            self.assertEqual(d(cmd, unprotected), "ask", cmd)                        # default protected branches stay the owner's
        for cmd in ("rm -rf ~", "rm -rf /", "restic forget --prune", "rclone purge remote:b", "wsl --unregister Ubuntu",
                    "gh secret set TOKEN", "gh repo edit --visibility public"):
            self.assertEqual(d(cmd, pol), "ask", cmd)                                # irreversible wipes and credentials stay
        self.assertEqual(P.validate({"ceo": {"boundaries": {"credential_change": "ceo"}}})[0][:16], "boundary credent")
        self.assertEqual(P.validate({"ceo": {"boundaries": {"irreversible_wipe": "ceo"}}})[0][:16], "boundary irrever")
        self.assertEqual(P.validate({"ceo": {"boundaries": {"force_push": "ceo"}}}), [])

    def test_project_file_cannot_hand_boundaries_to_the_ceo(self):
        self.write_policy(P.project_policy_path(self.proj), {"ceo": {"mode": "independent", "boundaries": {"force_push": "ceo"}}})
        self.assertEqual(P.load(self.proj)[0]["ceo"]["boundaries"]["force_push"], "owner_approval")
        self.write_policy(P.user_policy_path(), {"ceo": {"boundaries": {"force_push": "ceo"}}})
        self.assertEqual(P.load(self.proj)[0]["ceo"]["boundaries"]["force_push"], "ceo")
        self.write_policy(P.project_policy_path(self.proj), {"ceo": {"boundaries": {"force_push": "owner_approval"}}})
        self.assertEqual(P.load(self.proj)[0]["ceo"]["boundaries"]["force_push"], "owner_approval")     # but can take it back

    def test_wildcard_environment_authorizes_every_deployment(self):
        pol = policy("independent", autonomy={"authorized_deployment": True}, deployment={"authorized_environments": ["*"]})
        for cmd in ("helm upgrade app ./c", "kubectl apply -f k8s/", "argocd app sync shop-prod", "vercel --prod"):
            self.assertEqual(d(cmd, pol), "delegated", cmd)

    def test_secret_names_and_file_writes_are_not_disclosure(self):
        k = "kubectl -n app get secret"
        for cmd in ("cat > values.yaml <<'EOF'\nexistingSecret: app-db-credentials\nEOF", "cat <<'EOF' > v.yaml\nname: x-credentials\nEOF",
                    k + "s -o jsonpath='{.items[*].metadata.name}'", k + "s -o jsonpath='{range .items[*]}{.metadata.name}{\"\\n\"}{end}'",
                    k + "s -o go-template='{{range .items}}{{.metadata.name}}{{end}}'", k + " x -o jsonpath='{.type} {.metadata.name}'",
                    k + "s -o name; kubectl get pods -o jsonpath='{.items[*].status.phase}'", k + "s -o name && kubectl get pods -o yaml"):
            self.assertNotIn("credential_disclosure", [c for c, _ in P.classify(cmd)], cmd)
        for cmd in (k + " x -o yaml", k + " x -o json", k + " x -o jsonpath='{.data.password}'", k + "s -o jsonpath='{.items[*].stringData}'",
                    k + "s -o jsonpath='{.items[*]}'", k + " x -o jsonpath='{}'", k + " x -o jsonpath='{@}'", k + " x -o jsonpath='{..password}'",
                    k + " x -o jsonpath='{.metadata.annotations}'", k + "s -o go-template='{{range .items}}{{.}}{{end}}'",
                    k + " x -o go-template='{{index .data \"p\"}}'", k + "s -o go-template='{{range $s := .items}}{{$s}}{{end}}'",
                    k + "s -o jsonpath='{range .items[?(@.metadata.name==\"x\")]}{.data.p}{end}'", k + " x -o jsonpath-file=t.txt",
                    k + "s -o jsonpath='{.items[*].metadata.name}' && " + k + " x -o jsonpath='{.data}'",
                    k + " x -l 'a in (b|c)' -o jsonpath='{.data}'", k + " x \\\n  -o jsonpath='{.data.p}'", k + " x -o 'yaml'",
                    k + " x -o \"jsonpath={.data}\"", k + " x -o jsonpath='{.data}' ; echo \"unbalanced",
                    "cat ~/.aws/credentials", "cat ./gcp/app-credentials.json", "cat .env", "cat .env > copy.txt",
                    # parsing must follow the shell: redirections, quoting, flag spellings and order
                    k + " x 2>&1 -o yaml", k + " x >&2 -o yaml", k + " x &>/dev/stderr -o yaml", k + " x >| out -o yaml",
                    k + " x -o $'yaml'", "cat > /dev/stderr ~/.aws/credentials", "cat >/dev/tty .env", "cat <<< x .env",
                    k + " x -o jsonpath='{.metadata.name}'\"{.data.p}\"", k + " x -o jsonpath='{.metadata.name}' --template='{.data.p}'",
                    k + " x -o go-template --template='{{.data.p}}'", k + " x -o go-template='{{.metadata.name}}{{$}}'",
                    k + " x -o jsonpath='{$}'", k + " x -ojsonpath='{.data}'", k + " x -o=jsonpath='{.data}'",
                    k + " x -o template='{{.data.p}}'", k + " x -o templatefile=t.tmpl", k + " x -o custom-columns=P:.data.p",
                    "kubectl get -n app secret x -o yaml", "kubectl get -o yaml secret x", "kubectl get secret/x -o yaml",
                    "kubectl get 'secret' x -o yaml", k + " x --template='{{.data.p}}'", k + " x -o jsonpath"):
            self.assertIn("credential_disclosure", [c for c, _ in P.classify(cmd)], cmd)
        for cmd in (k + "s -o custom-columns=NAME:.metadata.name,TYPE:.type", "kubectl get configmap my-secret -o yaml",
                    k + "s -o name", k + "s -o wide", k + "s"):
            self.assertNotIn("credential_disclosure", [c for c, _ in P.classify(cmd)], cmd)

    def test_credential_disclosure_is_denied_by_default(self):
        for cmd in ("kubectl get secret db -o yaml", "gh auth token", "cat .env", "printenv", "Get-Content .\\.env", "kubectl config view --raw"):
            self.assertEqual(d(cmd, INDEPENDENT), "deny", cmd)
        for cmd in ("env FOO=1 npm test", "npm test", "kubectl get secrets", "cat README.md", "set -e"):
            self.assertEqual(d(cmd, INDEPENDENT), "none", cmd)


class Delegation(unittest.TestCase):
    def test_department_lead_within_delegated_scope(self):
        self.assertEqual(d("helm upgrade app ./c --kube-context staging", INDEPENDENT, agent="sre-engineer"), "delegated")
        self.assertEqual(d("gh release create v1", INDEPENDENT, agent="release-manager"), "delegated")
        self.assertEqual(d("git push origin feat/x", INDEPENDENT, agent="sre-engineer"), "deny")     # outside its delegation

    def test_specialists_and_unidentified_workers_are_denied(self):
        for agent in ("backend-developer", "", None):
            ev = {"tool_name": "Bash", "tool_input": {"command": "git push origin feat/x"}, "agent_id": "a1"}
            if agent is not None:
                ev["agent_type"] = agent
            self.assertEqual(P.evaluate(ev, INDEPENDENT)["decision"], "deny", agent)

    def test_plugin_prefix_is_ours_only(self):
        self.assertEqual(d("helm upgrade app ./c --kube-context staging", INDEPENDENT, agent="lazy-carl:sre-engineer"), "delegated")
        self.assertEqual(d("helm upgrade app ./c --kube-context staging", INDEPENDENT, agent="other:sre-engineer"), "deny")

    def test_main_session_started_with_agent_is_the_ceo(self):
        ev = {"tool_name": "Bash", "tool_input": {"command": "git push origin feat/x"}, "agent_type": "backend-developer"}
        self.assertEqual(P.evaluate(ev, INDEPENDENT)["decision"], "delegated")

    def test_delegate_approvals_off_keeps_leads_out(self):
        pol = copy.deepcopy(INDEPENDENT); pol["ceo"]["autonomy"]["delegate_approvals"] = False
        self.assertEqual(d("helm upgrade app ./c --kube-context staging", pol, agent="sre-engineer"), "deny")
        self.assertFalse(P.authorized(pol, "code-reviewer", "code_review")[0])
        self.assertTrue(P.authorized(pol, "ceo", "internal_architecture")[0])

    def test_security_remediation_workflow(self):
        for mode in ("supervised", "independent"):
            pol = policy(mode)
            self.assertTrue(P.authorized(pol, "application-security-reviewer", "security_remediation")[0], mode)
            self.assertFalse(P.authorized(pol, "backend-developer", "security_remediation")[0], mode)
        self.assertTrue(P.authorized(INDEPENDENT, "architecture-advisor", "internal_architecture")[0])
        self.assertTrue(P.authorized(INDEPENDENT, "qa-engineer", "code_review")[0])


class Records(Isolated):
    def test_role_claims_must_match_the_real_caller(self):
        cli = "python3 ~/.claude/hooks/lazy_carl_policy.py record --as %s --action code_review --summary ok"
        self.assertEqual(d(cli % "code-reviewer", INDEPENDENT, agent="code-reviewer"), "delegated")
        self.assertEqual(d(cli % "ceo", INDEPENDENT, agent="code-reviewer"), "deny")          # impersonating the CEO
        self.assertEqual(d(cli % "qa-engineer", INDEPENDENT), "deny")                          # the CEO posing as a lead
        self.assertEqual(d(cli % "owner", INDEPENDENT), "deny")                                # nobody but the owner
        self.assertEqual(d(cli % "ceo", INDEPENDENT), "delegated")
        self.assertEqual(d("cd hooks && python3 -m lazy_carl_policy record --as owner --action code_review --summary x", INDEPENDENT), "deny")
        self.assertEqual(d("python3 -c 'import lazy_carl_policy'", INDEPENDENT), "ask")

    def test_record_refuses_unauthorized_actions_and_keeps_history(self):
        with self.assertRaises(SystemExit):
            P.main(["record", "--as", "owner", "--action", "code_review", "--summary", "x"])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(P.main(["record", "--as", "backend-developer", "--action", "code_review", "--summary", "lgtm token=abcdefgh"]), 3)
            self.assertEqual(P.main(["record", "--as", "code-reviewer", "--action", "code_review", "--summary", "PR 12"]), 0)
        with open(P.log_path("decisions.jsonl"), encoding="utf-8") as f:
            rows = [json.loads(x) for x in f]
        self.assertTrue(rows[0]["result"].startswith("refused"))
        self.assertIn("[REDACTED]", rows[0]["summary"])
        self.assertEqual(rows[1]["result"], "recorded")


class ProtectedFiles(Isolated):
    def test_policy_settings_and_hooks_need_the_owner(self):
        for path in (P.user_policy_path(), os.path.join(self.cfg, "settings.json"), os.path.join(self.cfg, "hooks", "approval-gate.py"),
                     os.path.join(self.proj, ".claude", "lazy-carl", "ceo-policy.json"), os.path.join(self.proj, ".claude", "settings.local.json")):
            ev = {"tool_name": "Write", "tool_input": {"file_path": path}, "cwd": self.proj}
            self.assertEqual(P.evaluate(ev, INDEPENDENT)["decision"], "ask", path)
            self.assertEqual(P.evaluate(dict(ev, agent_id="a", agent_type="sre-engineer"), INDEPENDENT)["decision"], "deny", path)
        ev = {"tool_name": "Edit", "tool_input": {"file_path": os.path.join(self.proj, ".claude", "agents", "x.md")}, "cwd": self.proj}
        self.assertEqual(P.evaluate(ev, INDEPENDENT)["decision"], "none")

    def test_mode_switch_and_shell_writes_need_the_owner_in_both_modes(self):
        for pol in (policy(), INDEPENDENT):
            self.assertEqual(d("python3 ~/.claude/hooks/lazy_carl_policy.py set-mode independent", pol), "ask")
            self.assertEqual(d("python3 ~/.claude/hooks/lazy_carl_policy.py set-mode independent", pol, agent="sre-engineer"), "deny")
            self.assertEqual(d("echo '{}' > ~/.claude/lazy-carl/ceo-policy.json", pol), "ask")
            self.assertEqual(d("sed -i s/x/y/ .claude\\settings.json", pol, tool="PowerShell"), "ask")
            self.assertEqual(d("python3 ~/.claude/hooks/lazy_carl_policy.py status", pol), "none")
            self.assertEqual(d("./scripts/ceo-mode.sh independent", pol), "ask")
            self.assertEqual(d(".\\scripts\\ceo-mode.ps1 independent", pol, tool="PowerShell"), "ask")
            self.assertEqual(d("./scripts/ceo-mode.sh status", pol), "none")
            self.assertEqual(d("./scripts/ceo-mode.sh", pol), "none")


class Configuration(Isolated):
    def test_schema_rejects_weakening_and_typos(self):
        self.assertEqual(P.validate(P.DEFAULTS), [])
        with open(os.path.join(REPO, "examples", "ceo-policy.json"), encoding="utf-8") as f:
            self.assertEqual(P.validate(json.load(f)), [])
        bad = [{"ceo": {"mode": "god"}}, {"ceo": {"boundaries": {"infrastructure_destruction": "allow"}}},
               {"ceo": {"autonomy": {"authorized_push": True}}}, {"ceo": {"delegation": {"owner": ["deploy"]}}},
               {"ceo": {"delegation": {"sre-engineer": ["anything"]}}}, {"ceo": {"boundaries": {"force_push": "configured_limit"}}},
               {"ceo": {"autonomy": {"authorized_git_push": "yes"}}}, {"other": 1}, {"ceo": {"spending_limit_usd": -1}}]
        for doc in bad:
            self.assertTrue(P.validate(doc), doc)

    def test_no_policy_file_is_supervised_and_invalid_file_falls_back(self):
        pol, sources, warnings = P.load(self.proj)
        self.assertEqual((pol["ceo"]["mode"], sources, warnings), ("supervised", ["defaults"], []))
        os.makedirs(os.path.dirname(P.user_policy_path()))
        with open(P.user_policy_path(), "w") as f:
            f.write('{"ceo": {"mode": "independent", "boundaries": {"force_push": "allow"}}}')
        pol, _, warnings = P.load(self.proj)
        self.assertEqual(pol["ceo"]["mode"], "supervised")
        self.assertTrue(warnings)

    def test_project_policy_can_tighten_but_never_loosen(self):
        self.write_policy(P.user_policy_path(), {"ceo": {"mode": "independent", "autonomy": {"authorized_deployment": True},
                                                         "boundaries": {"credential_disclosure": "deny"}}})
        self.write_policy(P.project_policy_path(self.proj), {"ceo": {
            "mode": "supervised", "autonomy": {"authorized_git_push": False, "authorized_release": True},
            "boundaries": {"credential_disclosure": "owner_approval", "force_push": "deny"},
            "delegation": {"backend-developer": ["deploy"], "sre-engineer": ["deploy", "release"]}}})
        c = P.load(self.proj)[0]["ceo"]
        self.assertEqual(c["mode"], "supervised")
        self.assertFalse(c["autonomy"]["authorized_git_push"])
        self.assertFalse(c["autonomy"]["authorized_release"])           # cannot switch on what the user left off
        self.assertTrue(c["autonomy"]["authorized_deployment"])
        self.assertEqual(c["boundaries"]["credential_disclosure"], "deny")
        self.assertEqual(c["boundaries"]["force_push"], "deny")
        self.assertNotIn("backend-developer", c["delegation"])
        self.assertEqual(c["delegation"]["sre-engineer"], ["deploy"])

    def test_mode_persists_per_scope(self):
        with redirect_stdout(io.StringIO()):
            P.set_mode("independent", "user", self.proj)
            self.assertEqual(P.load(self.proj)[0]["ceo"]["mode"], "independent")
            P.set_mode("supervised", "project", self.proj)
            self.assertEqual(P.load(self.proj)[0]["ceo"]["mode"], "supervised")
            self.assertEqual(P.load(self.tmp.name)[0]["ceo"]["mode"], "independent")      # other projects keep the user mode
            with open(P.user_policy_path(), "w") as f:
                f.write("{broken")
            with self.assertRaises(SystemExit):
                P.set_mode("independent", "user", self.proj)                          # never overwrite a file it cannot read

    def test_legacy_switches_and_unattended_modes(self):
        self.assertEqual(d("git push origin feat/x", INDEPENDENT, gate_env="deny"), "deny")
        self.assertEqual(d("terraform destroy", INDEPENDENT, gate_env="off"), "none")
        self.assertEqual(d("git push origin main", policy(), permission_mode="bypassPermissions"), "deny")
        self.assertEqual(d("git push origin main", policy(), permission_mode="dontAsk"), "deny")
        self.assertEqual(d("git push origin main", policy(), permission_mode="default"), "ask")


class Platforms(unittest.TestCase):
    def test_windows_powershell_and_git_bash_spellings(self):
        pol = policy()
        for cmd in ("git.exe push origin x", "& git push origin x", "& \"C:\\Program Files\\Git\\cmd\\git.exe\" push",
                    "C:\\tools\\kubectl.exe apply -f x", "GIT PUSH origin x", "git --no-pager push", "git -C repo push",
                    "terraform.exe destroy", "Remove-Item -Recurse -Force C:\\"):
            self.assertNotEqual(d(cmd, pol, tool="PowerShell"), "none", cmd)
        self.assertEqual(d("Get-ChildItem env:", pol, tool="PowerShell"), "deny")

    def test_hook_runs_as_a_process_and_audits(self):
        with tempfile.TemporaryDirectory() as cfg:
            env = dict(os.environ, CLAUDE_CONFIG_DIR=cfg, LAZY_CARL_GATE="")
            def run(ev):
                r = subprocess.run([sys.executable, os.path.join(REPO, "hooks", "approval-gate.py")], input=json.dumps(ev),
                                   capture_output=True, text=True, env=env, timeout=30)
                return r.returncode, r.stdout
            rc, out = run({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git push origin main --token=abcdef123456"}})
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "ask")
            self.assertEqual(run({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}}), (0, ""))
            self.assertEqual(run({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "git push origin x"}}), (0, ""))
            r = subprocess.run([sys.executable, os.path.join(REPO, "hooks", "approval-gate.py")], input="not json",
                               capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual((r.returncode, r.stdout), (1, ""))      # non-blocking error, as before
            with open(os.path.join(cfg, "lazy-carl", "audit.jsonl"), encoding="utf-8") as f:
                rows = [json.loads(x) for x in f]
            self.assertEqual([(x["phase"], x["decision"]) for x in rows], [("pre", "ask"), ("post", "executed")])
            self.assertNotIn("abcdef123456", rows[0]["command"])

    def test_gate_fails_closed_on_internal_error(self):
        with mock.patch.object(P, "evaluate", side_effect=RuntimeError("boom")):
            ev = {"tool_name": "Bash", "tool_input": {"command": "git push origin x"}}
            self.assertEqual(gate.fail_closed(ev, "boom")["hookSpecificOutput"]["permissionDecision"], "ask")
            self.assertEqual(gate.fail_closed(dict(ev, agent_id="a"), "boom")["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIsNone(gate.fail_closed({"tool_name": "Bash", "tool_input": {"command": "ls"}}, "boom"))


class Installation(unittest.TestCase):
    def test_script_install_and_plugin_ship_the_policy(self):
        sys.path.insert(0, os.path.join(REPO, "scripts"))
        s = importlib.util.spec_from_file_location("workforce", os.path.join(REPO, "scripts", "workforce.py"))
        wf = importlib.util.module_from_spec(s); s.loader.exec_module(wf)
        self.assertIn("hooks/lazy_carl_policy.py", wf.plan())
        self.assertIn("lazy-carl", wf.MANAGED)
        for p in ("hooks/hooks.json", "examples/hooks-settings.json"):
            with open(os.path.join(REPO, p), encoding="utf-8") as f:
                h = json.load(f)["hooks"]
            self.assertIn("Write", h["PreToolUse"][0]["matcher"])
            self.assertIn("approval-gate.py", h["PostToolUse"][0]["hooks"][0]["command"])
        self.assertTrue(os.path.isfile(os.path.join(REPO, "skills", "ceo-mode", "SKILL.md")))


if __name__ == "__main__":
    unittest.main()
