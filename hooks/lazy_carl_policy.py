#!/usr/bin/env python3
"""lazy-carl CEO Mode policy: who may approve which operation, in Supervised or Independent mode.

Pure policy and decision logic, used by `approval-gate.py` (the Claude Code hook) and run directly
as the CEO Mode command line. Standard library only, Python 3.8+, Linux, macOS, WSL and Windows.

    lazy_carl_policy.py status [--json]              effective mode, authority and boundaries
    lazy_carl_policy.py set-mode supervised|independent [--scope user|project]
    lazy_carl_policy.py validate [FILE]              check a policy file against the schema
    lazy_carl_policy.py record --as ROLE --action ACTION --summary TEXT [--reason TEXT]
    lazy_carl_policy.py history [--limit N] [--decisions|--audit]

Policy files (JSON):  user    $CLAUDE_CONFIG_DIR/lazy-carl/ceo-policy.json (default ~/.claude)
                      project <project>/.claude/lazy-carl/ceo-policy.json
The gate never returns "allow": in Independent mode it steps aside and Claude Code's own
permission settings decide. A CEO approval never overrides the runtime permission policy.
"""
import argparse, copy, datetime, fnmatch, hashlib, json, os, re, shlex, subprocess, sys

VERSION = 1
MODES = ("supervised", "independent")
OWNER, DENY, CEO = "owner_approval", "deny", "ceo"

# Operations the CEO may authorize in Independent mode (each behind an autonomy flag and a delegation).
OPERATIONS = {"git_push": "authorized_git_push", "git_merge": "authorized_merge",
              "release": "authorized_release", "deploy": "authorized_deployment"}
# Decisions recorded with `record` (no command runs; the record is the approval trace).
DECISIONS = ("implementation_approach", "internal_architecture", "code_review", "security_remediation", "backlog_priority")
# Hard boundaries: never below owner approval, in either mode.
BOUNDARIES = ("production_data_deletion", "infrastructure_destruction", "credential_disclosure", "credential_change",
              "security_control_disabling", "access_policy_change", "financial_spending", "force_push", "irreversible_wipe")
# The only boundaries the owner may hand to the CEO ("ceo" in the user policy file): the main session decides after an
# its own judgment, workers are still denied. Force push to a default protected branch stays with the owner regardless.
CEO_DECIDABLE = ("production_data_deletion", "infrastructure_destruction", "force_push")
ALWAYS_PROTECTED = ("main", "master", "production", "release/*")

DEFAULTS = {
    "version": VERSION,
    "ceo": {
        "mode": "supervised",
        "autonomy": {"independent_decisions": True, "delegate_approvals": True, "automatic_backlog_execution": True,
                     "autonomous_testing": True, "autonomous_security_remediation": True,
                     "authorized_git_push": True, "authorized_merge": False, "authorized_release": False,
                     "authorized_deployment": False},
        "notifications": {"progress_updates": False, "milestone_updates": True, "completion_report": True,
                          "critical_blockers": True, "security_incidents": True},
        "boundaries": {"production_data_deletion": OWNER, "infrastructure_destruction": OWNER,
                       "credential_disclosure": DENY, "credential_change": OWNER, "security_control_disabling": OWNER,
                       "access_policy_change": OWNER, "financial_spending": OWNER, "force_push": OWNER,
                       "irreversible_wipe": OWNER},
        "git": {"protected_branches": ["main", "master", "production", "release/*"]},
        "deployment": {"authorized_environments": [], "production_markers": ["prod", "production", "live"]},
        "spending_limit_usd": 0,
        # role -> what it may approve in Independent mode. "ceo" is the main session; others are agent names.
        "delegation": {
            "ceo": list(OPERATIONS) + list(DECISIONS),
            "architecture-advisor": ["internal_architecture", "code_review"],
            "system-architect": ["internal_architecture"],
            "software-architect": ["internal_architecture", "implementation_approach"],
            "qa-engineer": ["code_review"], "code-reviewer": ["code_review"],
            "security-architect": ["security_remediation"], "application-security-reviewer": ["security_remediation"],
            "sre-engineer": ["deploy"], "release-manager": ["release"],
            "product-manager": ["backlog_priority"], "project-manager": ["backlog_priority"],
        },
    },
}
# What a role may approve in Supervised mode: routine decisions only; everything else is the owner's.
SUPERVISED_DECISIONS = {"implementation_approach", "code_review", "security_remediation", "backlog_priority"}


# ------------------------------------------------------------------ files and loading

def config_dir():
    return os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")


def user_policy_path():
    return os.path.join(config_dir(), "lazy-carl", "ceo-policy.json")


def project_root(cwd):
    d = os.path.abspath(cwd or os.getcwd())
    while True:
        if os.path.isdir(os.path.join(d, ".git")) or os.path.isfile(os.path.join(d, ".git")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return os.path.abspath(cwd or os.getcwd())
        d = parent


def project_policy_path(cwd):
    return os.path.join(project_root(cwd), ".claude", "lazy-carl", "ceo-policy.json")


def log_path(name):
    return os.path.join(config_dir(), "lazy-carl", name)


def validate(doc):
    """Returns a list of schema errors; empty means valid. Unknown keys are errors, so typos cannot weaken a policy."""
    errs = []
    if not isinstance(doc, dict):
        return ["policy must be a JSON object"]
    for k in set(doc) - {"version", "ceo"}:
        errs.append("unknown key %r" % k)
    if doc.get("version", VERSION) != VERSION:
        errs.append("version must be %d" % VERSION)
    ceo = doc.get("ceo", {})
    if not isinstance(ceo, dict):
        return errs + ["ceo must be an object"]
    for k in set(ceo) - set(DEFAULTS["ceo"]):
        errs.append("unknown key ceo.%s" % k)
    if "mode" in ceo and ceo["mode"] not in MODES:
        errs.append("ceo.mode must be one of %s" % (MODES,))
    for sect in ("autonomy", "notifications"):
        v = ceo.get(sect, {})
        if not isinstance(v, dict):
            errs.append("ceo.%s must be an object" % sect); continue
        for k, x in v.items():
            if k not in DEFAULTS["ceo"][sect]:
                errs.append("unknown key ceo.%s.%s" % (sect, k))
            elif not isinstance(x, bool):
                errs.append("ceo.%s.%s must be true or false" % (sect, k))
    b = ceo.get("boundaries", {})
    if not isinstance(b, dict):
        errs.append("ceo.boundaries must be an object")
    else:
        for k, x in b.items():
            if k not in BOUNDARIES:
                errs.append("unknown boundary %r" % k)
            elif x == CEO and k not in CEO_DECIDABLE:
                errs.append("boundary %s cannot be handed to the CEO; only %s can" % (k, ", ".join(CEO_DECIDABLE)))
            elif x not in (OWNER, DENY, CEO, "configured_limit"):
                errs.append("boundary %s must be owner_approval, deny or ceo (a hard boundary is never automatic)" % k)
            elif x == "configured_limit" and k != "financial_spending":
                errs.append("only financial_spending takes configured_limit")
    for sect, key in (("git", "protected_branches"), ("deployment", "authorized_environments"), ("deployment", "production_markers")):
        v = ceo.get(sect, {})
        if not isinstance(v, dict) or set(v) - set(DEFAULTS["ceo"][sect]):
            errs.append("ceo.%s has unknown keys or is not an object" % sect); continue
        if key in v and not (isinstance(v[key], list) and all(isinstance(s, str) and re.fullmatch(r"[A-Za-z0-9._/*-]+", s) for s in v[key])):
            errs.append("ceo.%s.%s must be a list of simple names" % (sect, key))
    if "spending_limit_usd" in ceo and (not isinstance(ceo["spending_limit_usd"], (int, float)) or ceo["spending_limit_usd"] < 0):
        errs.append("ceo.spending_limit_usd must be a number >= 0")
    d = ceo.get("delegation", {})
    if not isinstance(d, dict):
        errs.append("ceo.delegation must be an object")
    else:
        for role, acts in d.items():
            if role == "owner" or not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", role):
                errs.append("delegation role %r is not an agent name" % role)
            if not isinstance(acts, list) or set(acts) - set(OPERATIONS) - set(DECISIONS):
                errs.append("delegation.%s must list only %s" % (role, sorted(set(OPERATIONS) | set(DECISIONS))))
    return errs


def _read(path):
    if not os.path.isfile(path):
        return None, None
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        return None, "%s: %s" % (path, e)
    errs = validate(doc)
    return (None, "%s: %s" % (path, "; ".join(errs))) if errs else (doc, None)


def _merge(base, over):
    out = copy.deepcopy(base)
    for k, v in over.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else copy.deepcopy(v)
    return out


def _strictest(a, b):
    return DENY if DENY in (a, b) else CEO if a == b == CEO else OWNER     # a project file can never add "ceo"


def load(cwd=None):
    """Effective policy: defaults <- user file <- project file. A project file may switch the mode and narrow
    authority, but can never loosen a hard boundary or add delegation (a cloned repository is not trusted to).
    An invalid file is ignored with a warning, which leaves the stricter defaults in force."""
    warnings, sources = [], ["defaults"]
    pol = copy.deepcopy(DEFAULTS)
    user, err = _read(user_policy_path())
    if err:
        warnings.append("ignored invalid policy " + err)
    if user:
        pol = _merge(pol, user); sources.append(user_policy_path())
    proj, err = _read(project_policy_path(cwd))
    if err:
        warnings.append("ignored invalid policy " + err)
    if proj:
        c, p = pol["ceo"], proj.get("ceo", {})
        before_b, before_d, before_a = dict(c["boundaries"]), copy.deepcopy(c["delegation"]), dict(c["autonomy"])
        pol = _merge(pol, proj)
        c = pol["ceo"]
        c["boundaries"] = {k: _strictest(before_b.get(k, OWNER), c["boundaries"].get(k, OWNER)) for k in BOUNDARIES}
        c["delegation"] = {r: [a for a in acts if a in before_d.get(r, [])] for r, acts in c["delegation"].items() if r in before_d}
        c["autonomy"] = {k: before_a[k] and c["autonomy"].get(k, False) for k in before_a}     # project can only switch off
        sources.append(project_policy_path(cwd))
    for k, v in pol["ceo"]["boundaries"].items():
        if v == "configured_limit":     # a hook cannot see cost: the limit is for the CEO, the command still needs the owner
            pol["ceo"]["boundaries"][k] = OWNER
    return pol, sources, warnings


# ------------------------------------------------------------------ command classification

def _t(name):
    """A tool name as typed on any platform: kubectl, kubectl.exe, "C:\\x\\kubectl.exe", & kubectl."""
    return r"(?<![\w.-])%s(?:\.exe)?[\"']?" % name


# (category, pattern). Categories in BOUNDARIES are hard boundaries; the rest are OPERATIONS.
# Matching is on command text, case-insensitive; a false match costs one prompt, never a silent allow.
RULES = [
    ("production_data_deletion", r"\b(?:drop\s+(?:database|schema|table)|truncate\s+table)\b|" + _t("dropdb") + r"\s|\bflushall\b|\bflushdb\b|\bdropDatabase\s*\("),
    ("irreversible_wipe", _t("rm") + r"\s+(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|-r\s+-f|-f\s+-r|--recursive\s+--force)\s+(?:/|~|\$HOME|/\*|[a-z]:\\?)(?:\s|$)"),
    ("irreversible_wipe", _t("remove-item") + r".*-recurse.*\s(?:[a-z]:\\?|\$home|~)(?:\s|$)"),
    ("irreversible_wipe", _t("restic") + r"\s.*\b(?:forget|prune)\b|" + _t("velero") + r"\s+(?:backup|schedule)\s+delete\b|" + _t("rclone") + r"\s+(?:purge|delete)\b|"
     + _t("zfs") + r"\s+destroy\b|" + _t("lvremove") + r"\b|" + _t("wsl") + r"\s+--unregister\b|" + _t("aws") + r"\s+s3\s+(?:rm\s.*--recursive|rb)\b"),
    ("production_data_deletion", _t("docker") + r"\s+(?:volume\s+(?:rm|prune)|system\s+prune\s.*--volumes)\b|" + _t("podman") + r"\s+volume\s+(?:rm|prune)\b"),
    ("infrastructure_destruction", r"(?:%s|%s|%s)\s+(?:destroy\b|apply\b.*\s-destroy\b)" % (_t("terraform"), _t("tofu"), _t("terragrunt")) + "|" + _t("pulumi") + r"\s+destroy\b"),
    ("infrastructure_destruction", _t("helm") + r"\s+(?:uninstall|delete)\b|" + _t("argocd") + r"\s+app\s+delete\b|" + _t("gh") + r"\s+repo\s+delete\b"),
    ("infrastructure_destruction", _t("kubectl") + r"\b.*\sdelete\s+(?:.*\s)?(?:ns|namespaces?|pv|pvc|persistentvolumes?|persistentvolumeclaims?|nodes?|crds?|customresourcedefinitions?|statefulsets?|sts)\b|"
     + _t("kubectl") + r"\b.*\sdelete\b.*\s(?:--all\b|-A\b|--all-namespaces\b)"),
    ("infrastructure_destruction", r"(?:%s|%s|%s|%s|%s)\s.*\b(?:delete|terminate-instances|delete-stack|destroy)\b" % (_t("aws"), _t("gcloud"), _t("az"), _t("doctl"), _t("hcloud"))),
    ("credential_disclosure", _t("kubectl") + r"\s.*config\s+view\b.*--raw\b"),
    # Getting Secrets with an output flag: a loose match here, judged per command by _secret_output_part()
    ("secret_get", _t("kubectl") + r"\b.*\bget\b(?=.*secret)(?=.*(?:\s-o|\s--output|\s--template))"),
    ("credential_disclosure", _t("gh") + r"\s+auth\s+(?:token\b|status\b.*(?:-t\b|--show-token\b))|" + _t("aws") + r"\s+configure\s+get\s+\S*secret|" + _t("vault") + r"\s+(?:kv\s+)?(?:get|read)\b"),
    ("credential_disclosure", r"(?:^|[;&|(]\s*)(?:printenv|env|set|get-childitem\s+env:|gci\s+env:|dir\s+env:|ls\s+env:)\s*(?:$|[;&|)])"),
    ("credential_disclosure", r"(?:%s|%s|%s|%s|%s|%s)\s[^;&|\n]*(?:\.env\b|\.env\.\w+|credentials(?:\.json)?\b|\.credentials|id_rsa|id_ed25519|\.pem\b|\.p12\b|\.pfx\b|\.key\b|seo\.env\b|\.netrc\b|\.pgpass\b)"
     % (_t("cat"), _t("type"), _t("get-content"), _t("gc"), _t("less"), _t("more"))),     # one line: a heredoc body is not the command
    ("credential_change", _t("gh") + r"\s+secret\s+(?:set|delete|remove)\b|" + _t("kubectl") + r"\b.*\s(?:create|apply|patch|edit|delete)\s+secrets?\b|"
     + _t("vault") + r"\s+(?:kv\s+)?(?:put|delete|destroy|patch)\b|" + _t("aws") + r"\s+(?:secretsmanager|ssm)\s+(?:put|rotate|delete|update)|" + _t("aws") + r"\s+iam\s+(?:create|delete|update)-access-key"),
    ("access_policy_change", _t("gh") + r"\s+repo\s+(?:edit|rename|archive)\b|" + _t("gh") + r"\s+api\b.*(?:/collaborators|/protection|/rulesets|/teams|/members|/keys|/hooks)\b.*(?:-X|--method)\s*=?\s*(?:post|put|patch|delete)|"
     + _t("gh") + r"\s+api\b.*(?:-X|--method)\s*=?\s*(?:post|put|patch|delete)\b.*(?:/collaborators|/protection|/rulesets|/teams|/members|/keys|/hooks)"),
    ("access_policy_change", _t("kubectl") + r"\b.*\s(?:create|apply|patch|edit|delete)\s+(?:cluster)?rolebindings?\b|" + _t("aws") + r"\s+iam\s+(?:attach|put|create|delete|detach|update)-|"
     + r"\b(?:add|remove|set)-iam-policy(?:-binding)?\b|" + _t("az") + r"\s+role\s+assignment\s+(?:create|delete)\b"),
    ("security_control_disabling", r"--dangerously-skip-permissions\b|--no-verify\b|\bsetenforce\s+0\b|" + _t("ufw") + r"\s+disable\b|" + _t("systemctl") + r"\s+(?:stop|disable|mask)\s+(?:auditd|firewalld|ufw|apparmor)\b|"
     + r"\bset-mppreference\b.*-disable|\bnetsh\s+advfirewall\s+set\b.*\bstate\s+off\b|\bauditctl\s+-e\s*0\b"),
    ("financial_spending", r"(?:%s|%s|%s|%s|%s)\s.*\b(?:run-instances|create|create-cluster|create-db-instance|purchase|register-domain)\b" % (_t("aws"), _t("gcloud"), _t("az"), _t("doctl"), _t("hcloud"))),
    ("git_push", _t("git") + r"[^;&|\n]*\spush\b"),
    ("git_merge", _t("gh") + r"\s+pr\s+merge\b"),
    ("git_merge", _t("gh") + r"\s+api\b.*(?:/merges?\b|/pulls/\d+/merge)"),
    ("release", _t("git") + r"[^;&|\n]*\stag\s+(?:-[asfdm]\b|[A-Za-z0-9])|" + _t("gh") + r"\s+release\s+(?:create|delete|edit|upload)\b"),
    ("release", r"(?:%s|%s|%s|%s)\s+publish\b|%s\s+upload\b|%s\s+push\b" % (_t("npm"), _t("pnpm"), _t("yarn"), _t("cargo"), _t("twine"), _t("gem"))),
    ("release", r"(?:%s|%s)\s+(?:image\s+)?push\b|%s\s+copy\b" % (_t("docker"), _t("podman"), _t("skopeo"))),
    ("deploy", _t("helm") + r"\s+(?:install|upgrade|rollback)\b"),
    ("deploy", _t("kubectl") + r"\b.*\s(?:apply|delete|drain|cordon|scale|patch|replace|edit|create|set)\b|" + _t("kubectl") + r"\b.*\srollout\s+(?:restart|undo)\b"),
    ("deploy", _t("argocd") + r"\s+app\s+(?:sync|rollback|set|create)\b"),
    ("deploy", r"(?:%s|%s|%s)\s+apply\b|%s\s+up\b" % (_t("terraform"), _t("tofu"), _t("terragrunt"), _t("pulumi"))),
    ("deploy", _t("ansible-playbook") + r"\b(?!.*--check)"),
    ("deploy", r"(?:%s|%s|%s|%s|%s)\s+(?:deploy|publish)\b|%s\b.*--prod\b" % (_t("vercel"), _t("wrangler"), _t("netlify"), _t("flyctl"), _t("fly"), _t("vercel"))),
]
_COMPILED = [(c, re.compile(p, re.I | re.S)) for c, p in RULES]
# Shell command separators, Bash and PowerShell. Splitting is not quote-aware, which errs to more, smaller segments.
_SPLIT = re.compile(r"&&|\|\||[;\n|&]|\$\(|`|\)")
_CLI = re.compile(r"(?:lazy_carl_policy(?:\.py)?|ceo-mode\.(?:sh|ps1))\b[\"']?(?:\s+(\w[\w-]*)|\s*$)", re.I)
_READONLY_CLI = {"status", "history", "validate"}


def protected_paths(cwd=None):
    """Files whose change alters who may approve what: the policy, its logs, settings and the hook itself."""
    cfg = config_dir()
    return [os.path.join(cfg, "lazy-carl"), os.path.join(cfg, "settings.json"), os.path.join(cfg, "settings.local.json"),
            os.path.join(cfg, "hooks"), os.path.join(project_root(cwd), ".claude")]


def _norm(p):
    return os.path.normcase(os.path.normpath(p)).replace("\\", "/")


def is_protected_path(path, cwd=None):
    if not path:
        return False
    full = _norm(os.path.join(cwd or os.getcwd(), os.path.expanduser(path)))
    for p in protected_paths(cwd):
        q = _norm(p)
        if full == q or full.startswith(q.rstrip("/") + "/"):
            if q.endswith("/.claude") and not re.search(r"/\.claude/(?:lazy-carl/|settings(?:\.local)?\.json$|hooks/)", full):
                continue     # a project's own agents, commands and skills are ordinary project files
            return True
    return False


_PROTECTED_TEXT = re.compile(r"(?:\.claude[/\\](?:lazy-carl|settings(?:\.local)?\.json|hooks)|ceo-policy\.json|approval-gate|lazy_carl_policy|ceo-mode\.(?:sh|ps1))", re.I)


# Fields that never hold a Secret's value. Not annotations: last-applied-configuration carries the data.
_NAME_LEAVES = {"name", "namespace", "type", "kind", "uid", "creationtimestamp", "labels"}
_TEMPLATED = ("jsonpath", "jsonpath-as-json", "go-template", "template", "custom-columns")


def _names_expr(e):
    """A jsonpath, go-template or custom-columns expression that reads only name-like leaves. Fail closed on a
    bare object ({}, {@}, {{.}}), the root ($), recursion (..), any data field and every other leaf."""
    e = re.sub(r"range\s+\.items(?:\[[^\]]*\])?", "range", e)
    if re.search(r"(?<!meta)data|\$|\.\.|\.(?!\w)|\{\s*@?\s*\}", e, re.I):
        return False
    chains = re.findall(r"(?:\.\w+(?:\[[^\]]*\])?)+", e)
    return bool(chains) and all(re.findall(r"\.(\w+)", c)[-1].lower() in _NAME_LEAVES for c in chains)


def _names_only(toks):
    """True when every output flag of one kubectl command prints names only: -o name or wide, or templates whose
    every expression passes _names_expr. Anything else (yaml, json, template files, unknown) may print values."""
    outputs, exprs = [], []
    for i, t in enumerate(toks):
        nxt = toks[i + 1] if i + 1 < len(toks) else ""
        if t in ("-o", "--output"):
            outputs.append(nxt)
        elif t.startswith("--output="):
            outputs.append(t[9:])
        elif t.startswith("-o") and not t.startswith("--"):
            outputs.append(t[2:].lstrip("="))
        elif t == "--template":
            exprs.append(nxt)
        elif t.startswith("--template="):
            exprs.append(t[11:])
    if not outputs and not exprs:
        return False
    templated = bool(exprs)
    for v in outputs:
        fmt, _, e = v.partition("=")
        if fmt.lower() in ("name", "wide"):
            continue
        if fmt.lower() not in _TEMPLATED:
            return False
        templated = True
        if e:
            exprs.append(e)
    return not (templated and not exprs) and all(_names_expr(e) for e in exprs)


_SECRET_GET = dict(_COMPILED)["secret_get"]


def _secret_output_part(part):
    """True when this one command gets Secrets with output that can carry their values. Unparseable: True."""
    if not _SECRET_GET.search(part):
        return False
    try:
        toks = shlex.split(part)
    except ValueError:
        return True
    low = [t.lower() for t in toks]
    if "get" not in low:
        return True
    resources = [t for t in toks[low.index("get") + 1:] if not t.startswith("-")]
    if not any(re.fullmatch(r"(?:[\w.-]+,)*secrets?(?:\.[\w.]*)?(?:/\S*)?(?:,[\w./-]+)*", r, re.I) for r in resources):
        return False
    return not _names_only(toks)


def _commands(text):
    """The command line split like the shell: at ; & | and newlines outside quotes, not at redirections (2>&1,
    >&2, &>, >|), backslash escapes and line continuations honoured. ANSI-C quoting or unbalanced quotes return
    the whole text, so a check over the parts is never looser than one over the line."""
    text = text.replace("\\\n", " ")
    if "$'" in text:
        return [text]
    parts, cur, quote, i = [], [], None, 0
    while i < len(text):
        ch = text[i]
        prev, nxt = text[i - 1] if i else "", text[i + 1] if i + 1 < len(text) else ""
        if ch == "\\" and quote != "'":
            cur.append(text[i:i + 2]); i += 2; continue
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "\n" or ch == ";" or (ch == "&" and prev not in "<>" and nxt != ">") or (ch == "|" and prev != ">"):
            parts.append("".join(cur)); cur = []; i += 1; continue
        cur.append(ch); i += 1
    if quote:
        return [text]
    return [p for p in parts + ["".join(cur)] if p.strip()]


def classify(command):
    """[(category, segment)] for every gated operation in a command line. Detection runs on the whole text
    (a match anywhere counts); the segment is the piece of the command line it came from, for context checks."""
    hits = []
    command = command.replace("\\\n", " ")     # a line continuation is one command
    segments = [s for s in _SPLIT.split(command) if s.strip()] or [command]
    for cat, rx in _COMPILED:
        if not rx.search(command):
            continue
        segs = [s for s in segments if rx.search(s)] or [command]     # a match spanning separators keeps the whole line
        hits += [(cat, s) for s in segs]
    if _PROTECTED_TEXT.search(command):
        m = _CLI.search(command)
        sub = (m.group(1) or ("status" if "ceo-mode" in m.group(0).lower() else "")).lower() if m else ""
        if sub == "record":
            hits.append(("record", command))
        elif sub not in _READONLY_CLI or re.search(r"[>]|\btee\b|\bset-content\b|\bout-file\b", command, re.I):
            hits.append(("security_control_disabling", command))
    # Getting Secrets is disclosure when one command (not two neighbours) can print their values
    secret = [s for c, s in hits if c == "secret_get"]
    hits = [(c, s) for c, s in hits if c != "secret_get"]
    if secret and any(_secret_output_part(p) for p in _commands(command)):
        hits += [("credential_disclosure", s) for s in secret]
    # git push with force, delete or mirror is a hard boundary as well as a push
    for cat, seg in list(hits):
        if cat == "git_push" and re.search(r"\s(?:--force(?:-with-lease)?\b|-f\b|--mirror\b|--delete\b|-d\b|--prune\b|\+\S+|:\S+)", seg):
            hits.append(("force_push", seg))
    return hits


# ------------------------------------------------------------------ decisions

PLUGIN_PREFIX = "lazy-carl:"


def actor(event):
    """('ceo', None) for the main session; ('agent', name) for a subagent or teammate.
    A worker whose type cannot be read is treated as a specialist with no authority."""
    if event.get("agent_id"):     # agent_type alone also appears on a main session started with --agent
        name = event.get("agent_type")
        if isinstance(name, str) and name.startswith(PLUGIN_PREFIX):     # plugin install: only our own prefix, never another plugin's
            name = name[len(PLUGIN_PREFIX):]
        return "agent", (name if isinstance(name, str) and name and ":" not in name else None)
    return "ceo", None


def _role(kind, name):
    return "ceo" if kind == "ceo" else (name or "")


def _current_branch(seg, cwd):
    m = re.search(r"\s-C\s+(\"[^\"]+\"|'[^']+'|\S+)", seg)
    d = os.path.join(cwd or os.getcwd(), m.group(1).strip("\"'")) if m else (cwd or os.getcwd())
    try:
        out = subprocess.run(["git", "-C", d, "rev-parse", "--abbrev-ref", "HEAD"], capture_output=True, text=True, timeout=5)
        return out.stdout.strip() if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def _push_targets(seg, cwd):
    """Branch names a push writes to; None when it cannot be established (fail closed)."""
    if re.search(r"\s--all\b", seg):
        return None
    words = [w.strip("\"'") for w in seg.split()]
    i = next((n for n, w in enumerate(words) if w.lower() == "push"), None)
    args = [w for w in words[i + 1:] if not w.startswith("-")] if i is not None else []
    refs = args[1:]     # first is the remote
    if not refs:
        b = _current_branch(seg, cwd)
        return [b] if b and b != "HEAD" else None
    out = []
    for r in refs:
        t = r.split(":")[-1].replace("refs/heads/", "").lstrip("+")
        if t in ("HEAD", "@", ""):
            t = _current_branch(seg, cwd)
            if not t or t == "HEAD":
                return None
        out.append(t)
    return out


def _is_tag_push(seg, cwd):
    """A push that publishes tags is a release, whatever the push policy says."""
    if re.search(r"\s--(?:tags|follow-tags)\b|refs/tags/", seg):
        return True
    words = [w.strip("\"'") for w in seg.split()]
    i = next((n for n, w in enumerate(words) if w.lower() == "push"), None)
    refs = [w for w in words[i + 1:] if not w.startswith("-")][1:] if i is not None else []
    m = re.search(r"\s-C\s+(\"[^\"]+\"|'[^']+'|\S+)", seg)
    d = os.path.join(cwd or os.getcwd(), m.group(1).strip("\"'")) if m else (cwd or os.getcwd())
    for r in refs:
        name = r.split(":")[-1].lstrip("+")
        try:
            if name and subprocess.run(["git", "-C", d, "show-ref", "--verify", "--quiet", "refs/tags/" + name], timeout=5).returncode == 0:
                return True
        except (OSError, subprocess.SubprocessError):
            pass
    return False


def _env_ok(seg, dep):
    tokens = set(t.lower() for t in re.split(r"[^A-Za-z0-9]+", seg) if t)
    allowed = [e.lower() for e in dep["authorized_environments"]]
    if "*" in allowed:     # the owner authorized every environment, production included
        return True, ""
    prod = [p.lower() for p in dep["production_markers"]]
    if any(p in tokens for p in prod) and not any(p in allowed for p in prod):
        return False, "it targets production, which is not an authorized environment"
    if not any(e in tokens for e in allowed):
        return False, "no authorized environment (%s) is named in the command" % (", ".join(allowed) or "none configured")
    return True, ""


def evaluate(event, policy, gate_env=""):
    """The decision for one tool call: {"decision": deny|ask|delegated|none, "category", "reason", "actor", "mode"}.
    "delegated" means a gated operation the policy authorizes: the hook prints nothing and Claude Code's own
    permission rules decide. "none" means nothing gated was found."""
    ceo = policy["ceo"]
    mode = ceo["mode"]
    kind, name = actor(event)
    role = _role(kind, name)
    tool = event.get("tool_name") or "Bash"
    ti = event.get("tool_input") or {}
    cwd = event.get("cwd")
    hits = []
    if tool in ("Edit", "Write", "MultiEdit", "NotebookEdit"):
        if is_protected_path(ti.get("file_path") or ti.get("notebook_path"), cwd):
            hits.append(("security_control_disabling", ti.get("file_path") or ti.get("notebook_path")))
    else:
        cmd = ti.get("command")
        if isinstance(cmd, str):
            hits = classify(cmd)
    base = {"actor": role or "unknown-agent", "mode": mode}
    if not hits or gate_env == "off":
        return dict(base, decision="none", category=None, reason="")
    results = []
    for cat, seg in hits:
        results.append((cat,) + _one(cat, seg, kind, role, ceo, mode, cwd, event))
    if gate_env == "deny":
        results = [(c, "deny", r + " (LAZY_CARL_GATE=deny)" if d != "deny" else r) for c, d, r in results]
    rank = {"deny": 3, "ask": 2, "delegated": 1}
    cat, dec, why = max(results, key=lambda r: rank[r[1]])
    if dec == "ask" and event.get("permission_mode") in ("bypassPermissions", "dontAsk"):
        dec, why = "deny", why + "; nobody can be asked in %s mode" % event["permission_mode"]
    return dict(base, decision=dec, category=cat, reason=why)


def _owner(kind, what):
    if kind == "agent":
        return "deny", "%s needs the owner; workers do not do this, report back so the main session can ask" % what
    return "ask", "%s needs the owner's approval" % what


def _one(cat, seg, kind, role, ceo, mode, cwd, event):
    label = cat.replace("_", " ")
    if cat == "record":
        m = re.search(r"--as[=\s]+[\"']?([\w-]+)", seg)
        claimed = m.group(1).lower() if m else ""
        if claimed == "owner":
            return "deny", "only the owner records owner decisions, from their own terminal"
        if claimed != role:
            return "deny", "a decision recorded as %r must come from %r itself; this call comes from %r" % (claimed, claimed, role or "an unidentified agent")
        return "delegated", "record by its own role"
    if cat in BOUNDARIES:
        if ceo["boundaries"].get(cat, OWNER) == DENY:
            return "deny", "hard boundary %s: denied by policy; the owner runs it outside Claude if it is really needed" % label
        if ceo["boundaries"].get(cat, OWNER) == CEO and kind == "ceo" and mode == "independent":
            if cat == "force_push":
                targets = _push_targets(seg, cwd)
                prot = set(ALWAYS_PROTECTED) | set(ceo["git"]["protected_branches"])
                if targets is None or any(fnmatch.fnmatch(t, p) for t in targets for p in prot):
                    return _owner(kind, "hard boundary force push to a protected or unknown branch")
            return "delegated", "hard boundary %s handed to the CEO by the owner" % label
        return _owner(kind, "hard boundary %s" % label)
    # an operation the CEO may authorize
    if cat == "git_push" and mode == "independent" and _is_tag_push(seg, cwd):
        cat, label = "release", "release (tag push)"
    if mode != "independent":
        return _owner(kind, "%s (Supervised CEO mode)" % label)
    if not ceo["autonomy"].get(OPERATIONS[cat], False):
        return _owner(kind, "%s (not authorized in the CEO policy: %s is off)" % (label, OPERATIONS[cat]))
    if kind == "agent" and not ceo["autonomy"].get("delegate_approvals", False):
        return _owner(kind, "%s (delegate_approvals is off)" % label)
    if cat not in ceo["delegation"].get(role, []):
        return _owner(kind, "%s (%s has no delegated authority for it)" % (label, role or "an unidentified agent"))
    if cat == "git_push":
        targets = _push_targets(seg, cwd)
        if targets is None:
            return _owner(kind, "git push (the target branch cannot be established)")
        prot = [t for t in targets if any(fnmatch.fnmatch(t, p) for p in ceo["git"]["protected_branches"])]
        if prot:
            return _owner(kind, "git push to protected branch %s" % ", ".join(prot))
    if cat == "deploy":
        ok, why = _env_ok(seg, ceo["deployment"])
        if not ok:
            return _owner(kind, "deployment (%s)" % why)
    return "delegated", "%s authorized for %s in Independent CEO mode" % (label, role)


# ------------------------------------------------------------------ records

_REDACT = re.compile(r"(?i)((?:password|passwd|secret|token|api[_-]?key|authorization)\s*[=:]\s*|bearer\s+)\S+|\b[A-Za-z0-9+/_-]{32,}\b")


def redact(text):
    return _REDACT.sub(lambda m: (m.group(1) or "") + "[REDACTED]", text)[:500]


def append(name, record):
    p = log_path(name)
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(record) + "\n")
    except OSError as e:
        print("lazy-carl: could not write %s: %s" % (p, e), file=sys.stderr)


def audit(event, result, phase="pre"):
    ti = event.get("tool_input") or {}
    text = ti.get("command") or ti.get("file_path") or ti.get("notebook_path") or ""
    append("audit.jsonl", {"time": now(), "phase": phase, "session": event.get("session_id"), "cwd": event.get("cwd"),
                           "tool": event.get("tool_name"), "actor": result["actor"], "mode": result["mode"],
                           "category": result["category"], "decision": result["decision"], "reason": result["reason"],
                           "command": redact(text), "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()})


def now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def authorized(policy, role, action):
    c = policy["ceo"]
    if action not in DECISIONS:
        return False, "unknown action %r" % action
    if role == "owner":
        return True, "owner"
    if c["mode"] == "supervised":
        if action not in SUPERVISED_DECISIONS:
            return False, "%s needs the owner in Supervised CEO mode" % action
    elif role != "ceo" and not c["autonomy"]["delegate_approvals"]:
        return False, "delegate_approvals is off"
    if action not in c["delegation"].get(role, []):
        return False, "%s has no delegated authority for %s" % (role, action)
    return True, "delegated"


# ------------------------------------------------------------------ command line

def _status(cwd):
    pol, sources, warnings = load(cwd)
    c = pol["ceo"]
    return {"mode": c["mode"], "sources": sources, "warnings": warnings,
            "user_policy": user_policy_path(), "project_policy": project_policy_path(cwd),
            "autonomy": c["autonomy"], "notifications": c["notifications"], "boundaries": c["boundaries"],
            "protected_branches": c["git"]["protected_branches"], "deployment": c["deployment"],
            "spending_limit_usd": c["spending_limit_usd"], "delegation": c["delegation"]}


def set_mode(mode, scope, cwd):
    path = user_policy_path() if scope == "user" else project_policy_path(cwd)
    doc, err = _read(path)
    if err:
        raise SystemExit("refusing to overwrite an invalid policy file: " + err)
    doc = doc or {"version": VERSION, "ceo": {}}
    doc.setdefault("ceo", {})["mode"] = mode
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(doc, indent=2) + "\n")
    os.replace(tmp, path)
    append("decisions.jsonl", {"time": now(), "cwd": cwd, "role": "owner", "action": "ceo_mode",
                               "summary": "CEO mode set to %s (%s scope)" % (mode, scope), "result": "recorded"})
    return path


def main(argv=None):
    ap = argparse.ArgumentParser(prog="lazy_carl_policy.py", description="lazy-carl CEO Mode policy")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("status"); s.add_argument("--json", action="store_true")
    s = sub.add_parser("set-mode"); s.add_argument("mode", choices=MODES); s.add_argument("--scope", choices=("user", "project"), default="user")
    s = sub.add_parser("validate"); s.add_argument("file", nargs="?")
    s = sub.add_parser("record", help="record an approval or decision (the hook checks --as against the real caller)")
    s.add_argument("--as", dest="role", required=True); s.add_argument("--action", required=True, choices=DECISIONS)
    s.add_argument("--summary", required=True); s.add_argument("--reason", default="")
    s = sub.add_parser("history"); s.add_argument("--limit", type=int, default=20)
    g = s.add_mutually_exclusive_group(); g.add_argument("--decisions", action="store_true"); g.add_argument("--audit", action="store_true")
    a = ap.parse_args(argv)
    cwd = os.getcwd()
    if a.cmd == "status":
        st = _status(cwd)
        if a.json:
            print(json.dumps(st, indent=2))
        else:
            print("CEO mode: %s" % st["mode"].capitalize())
            print("Policy: %s" % " <- ".join(st["sources"]))
            for w in st["warnings"]:
                print("WARNING: " + w)
            print("Authorized operations: %s" % (", ".join(k for k, f in OPERATIONS.items() if st["autonomy"][f]) if st["mode"] == "independent" else "none (Supervised: the owner approves)"))
            print("Deployment environments: %s" % (", ".join(st["deployment"]["authorized_environments"]) or "none"))
            print("Protected branches: %s" % ", ".join(st["protected_branches"]))
            print("Hard boundaries: %s" % ", ".join("%s=%s" % kv for kv in sorted(st["boundaries"].items())))
        return 0
    if a.cmd == "set-mode":
        print("CEO mode set to %s in %s" % (a.mode, set_mode(a.mode, a.scope, cwd)))
        return 0
    if a.cmd == "validate":
        if not a.file:
            _, _, warnings = load(cwd)
            print("\n".join(warnings) or "ok: effective policy is valid")
            return 1 if warnings else 0
        doc, err = _read(a.file)
        if err is None and doc is None:
            print("no such file: " + a.file); return 1
        print(err or "ok: " + a.file)
        return 1 if err else 0
    if a.cmd == "record":
        if a.role == "owner":
            raise SystemExit("owner decisions are not recorded with this command; the owner's own actions (set-mode) record themselves")
        pol, _, _ = load(cwd)
        ok, why = authorized(pol, a.role, a.action)
        rec = {"time": now(), "cwd": cwd, "mode": pol["ceo"]["mode"], "role": a.role, "action": a.action,
               "summary": redact(a.summary), "reason": redact(a.reason), "result": "recorded" if ok else "refused: " + why}
        append("decisions.jsonl", rec)
        print(json.dumps(rec))
        return 0 if ok else 3
    p = log_path("audit.jsonl" if a.audit else "decisions.jsonl")
    rows = []
    if os.path.isfile(p):
        with open(p, encoding="utf-8") as f:
            rows = [json.loads(x) for x in f.read().splitlines() if x.strip()]
    print(json.dumps(rows[-a.limit:], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
