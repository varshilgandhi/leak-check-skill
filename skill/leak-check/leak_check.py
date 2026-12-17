#!/usr/bin/env python3
"""leak-check: find secrets (API keys, tokens, passwords, private keys) on this laptop, offline.

Answers three questions:
  1. Did an AI coding assistant ever see a secret?  (Claude Code session logs on this laptop)
  2. Are secrets sitting in project folders or in git history (even "deleted" ones)?
  3. Is any repo with a hit public on GitHub?  (only with --check-public; the one network call,
     and it sends only the repo URL, never a secret)

It NEVER prints a secret. Every value is shown as its first 4 characters + length, plus a short
fingerprint (a hash), so the same key can be matched across places without revealing it.

Pure Python 3, no installs. Usage:
  python3 leak_check.py ~/projects              # folders + git history + Claude logs
  python3 leak_check.py ~/work --no-ai-logs     # skip the AI logs
  python3 leak_check.py ~/work --report out.md  # also write a report (redacted)
  python3 leak_check.py ~/work --check-public   # also check if repos with hits are public
"""
import argparse, hashlib, json, math, os, re, subprocess, sys, urllib.request
from collections import defaultdict
from pathlib import Path

# ---------------------------------------------------------------- patterns
# (name, regex, group with the secret). Specific providers first; generic last.
PATTERNS = [
    ("AWS access key", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b", 1),
    ("AWS secret key", r"(?i)aws.{0,20}?(?:secret|private).{0,20}?['\"=: ]\s*['\"]?([A-Za-z0-9/+]{40})\b", 1),
    ("GitHub token", r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b", 1),
    ("GitHub fine-grained token", r"\b(github_pat_[A-Za-z0-9_]{60,255})\b", 1),
    ("GitLab token", r"\b(glpat-[A-Za-z0-9_\-]{20,})\b", 1),
    ("Anthropic API key", r"\b(sk-ant-[A-Za-z0-9_\-]{30,})\b", 1),
    ("OpenAI API key", r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,})\b", 1),
    ("Google API key", r"\b(AIza[0-9A-Za-z_\-]{35})\b", 1),
    ("Google OAuth client secret", r"\b(GOCSPX-[A-Za-z0-9_\-]{28})\b", 1),
    ("Slack token", r"\b(xox[abprs]-[A-Za-z0-9\-]{10,})\b", 1),
    ("Slack webhook", r"(https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,})", 1),
    ("Stripe live key", r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b", 1),
    ("Stripe test key", r"\b((?:sk|rk)_test_[A-Za-z0-9]{20,})\b", 1),
    ("Twilio API key", r"\b(SK[0-9a-f]{32})\b", 1),
    ("SendGrid key", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b", 1),
    ("Hugging Face token", r"\b(hf_[A-Za-z0-9]{34,})\b", 1),
    ("npm token", r"\b(npm_[A-Za-z0-9]{36})\b", 1),
    ("Telegram bot token", r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})\b", 1),
    ("Discord bot token", r"\b([MN][A-Za-z0-9_\-]{23,25}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38})\b", 1),
    ("Azure storage key", r"AccountKey=([A-Za-z0-9+/=]{80,90})", 1),
    ("Private key", r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)", 1),
    ("Database URL with password", r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s:/@'\"]+:[^\s@'\"]{3,}@[^\s'\"]+)", 1),
    ("JWT", r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b", 1),
    ("Password/secret in config",
     r"(?i)(?:password|passwd|pwd|secret|api[_\-]?key|access[_\-]?key|auth[_\-]?token|private[_\-]?key|client[_\-]?secret|token)([A-Za-z0-9_\-]{0,20})['\"]?\s*[:=]\s*['\"]?([^\s'\",;]{8,200})", 2),
]
COMPILED = [(n, re.compile(r), g) for n, r, g in PATTERNS]
# Cheap first pass: a line can only hold a secret if it has one of these. Skips ~99% of lines fast.
ANCHOR = re.compile(r"AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|sk-|AIza|GOCSPX-|xox[abprs]-|hooks\.slack|_live_|_test_|"
                    r"\bSK[0-9a-f]{32}|SG\.|hf_|npm_|:AA|AccountKey|PRIVATE KEY|://[^\s:/@]+:[^\s@]+@|eyJ|"
                    r"(?i:password|passwd|pwd|secret|api.?key|access.?key|token|discord)")
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/=]{3000,}")  # embedded images in logs: skip

PLACEHOLDER = re.compile(
    r"(?i)^(x+|\*+|\.+|<.*>|\$\{.*\}|\{\{.*\}\}|%.*%|changeme|change_me|your[_\-]?.*|example.*|.*example|"
    r"dummy.*|test|testing|password|secret|token|placeholder|redacted|none|null|undefined|true|false|"
    r"process\.env.*|os\.environ.*|env\(.*|getenv.*|settings\..*|config\..*|self\..*|import.*|required|optional)$")
# Generic rule: the KEY NAME must end in the secret word (DB_PASSWORD, OPENAI_API_KEY, bot_token) -
# not token_expires, tokens_in, password_hash, secret_patterns.
KEY_OK = re.compile(r"(?i)^[A-Za-z0-9_\.\-]*?(password|passwd|pwd|pass|secret|secret_?key|secret_access_key|api[_\-]?key|apikey|"
                    r"access[_\-]?key(_id)?|auth[_\-]?token|access[_\-]?token|refresh[_\-]?token|bot[_\-]?token|"
                    r"private[_\-]?key|client[_\-]?secret|signing[_\-]?key|token)$")
# ...and the VALUE must look like a secret, not code: no calls, variables, paths, attribute chains or plain words.
CODE_LIKE = re.compile(r"[()\[\]{}<>$`]|^(\.{0,2}/|~|https?:)|^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$|^[A-Za-z_]+$|^[A-Za-z]+_[A-Za-z_]+$|^\d+$")
PATHLIKE = re.compile(r"^[a-z0-9_.\-]*(/[a-z0-9_.\-]+)+(:\d+)*:?$")
VARLIKE = re.compile(r"^[A-Z0-9_]+=?$|^[A-Za-z_]+=$")
PHRASE = re.compile(r"(?i)(change.?me|change.?this|change.?in|replace|your|example|sample|dummy|placeholder|insert|xxx|todo|fixme|here|not.?a.?real|fake)")
KEY_CHARS = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")


def key_name(text, start):
    i = start
    while i > 0 and text[i - 1] in KEY_CHARS:
        i -= 1
    return text[i:start]


SENSITIVE_NAMES = re.compile(
    r"(?i)(^\.env(\..+)?$|^.*\.pem$|^.*\.key$|^.*\.p12$|^.*\.pfx$|^id_(rsa|dsa|ecdsa|ed25519)$|^credentials(\.json)?$|"
    r"^service[-_]?account.*\.json$|^\.npmrc$|^\.pypirc$|^\.netrc$|^\.git-credentials$|^secrets?\.(json|ya?ml|toml)$)")
SAFE_ENV_NAMES = re.compile(r"(?i)\.env\.(example|sample|template|dist)$")
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".next", "dist", "build", ".cache",
             ".tox", ".mypy_cache", ".pytest_cache", "site-packages", ".gradle", ".idea", "target", "Pods", ".terraform"}
TEXT_EXT_SKIP = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar", ".mp4", ".mov",
                 ".mp3", ".wav", ".woff", ".woff2", ".ttf", ".otf", ".so", ".dll", ".exe", ".bin", ".pyc", ".jar",
                 ".class", ".lock", ".svg", ".min.js", ".map", ".heic", ".psd", ".sqlite", ".db"}
MAX_FILE = 2 * 1024 * 1024


def entropy(s):
    if not s:
        return 0
    c = defaultdict(int)
    for ch in s:
        c[ch] += 1
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def redact(v):
    v = v.strip()
    if v.startswith("-----BEGIN"):
        return "-----BEGIN ... PRIVATE KEY-----"
    if "://" in v and "@" in v:  # db url: hide the password, keep the host
        return re.sub(r"(://[^:/@]+:)[^@]+(@)", r"\1****\2", v)[:80]
    return f"{v[:4]}**** ({len(v)} chars)"


def fp(v):
    return hashlib.sha256(v.strip().encode()).hexdigest()[:8]


def scan_text(text):
    """Yield (type, value) for secrets in text. Generic matches need to look random enough."""
    seen = set()
    if not ANCHOR.search(text):
        return
    for name, rx, g in COMPILED:
        for m in rx.finditer(text):
            v = m.group(g).strip().rstrip("\\")
            if not v or v in seen:
                continue
            if name == "Password/secret in config":
                key = key_name(text, m.start()) + m.group(0)[:m.start(1) - m.start()] + m.group(1)
                if not KEY_OK.match(key):
                    continue
                if (PLACEHOLDER.match(v) or CODE_LIKE.search(v) or PATHLIKE.match(v) or VARLIKE.match(v)
                        or PHRASE.search(v) or entropy(v) < 3.0 or len(set(v)) < 6):
                    continue
                kinds = sum([any(c.islower() for c in v), any(c.isupper() for c in v), any(c.isdigit() for c in v),
                             any(not c.isalnum() for c in v)])
                if kinds < 2:
                    continue
                if any(v in s or s in v for s in seen):
                    continue
            if name == "JWT" and entropy(v) < 4.0:
                continue
            seen.add(v)
            yield name, v


class Findings:
    def __init__(self):
        self.items = []  # dicts: where, kind, type, value(redacted), fp, detail

    def add(self, where, kind, typ, value, detail=""):
        self.items.append(dict(where=where, kind=kind, type=typ, shown=redact(value), fp=fp(value), detail=detail))


# ---------------------------------------------------------------- 1. AI logs
def ai_log_dirs():
    home = Path.home()
    cands = [home / ".claude" / "projects", home / ".claude" / "history.jsonl", home / ".claude" / "transcripts",
             home / ".codex" / "sessions", home / ".config" / "claude"]
    return [p for p in cands if p.exists()]


def scan_ai_logs(F):
    found_any = False
    groups = []
    for base in ai_log_dirs():
        files = [base] if base.is_file() else [p for p in base.rglob("*") if p.is_file() and p.suffix in (".jsonl", ".json", ".txt", ".md")]
        groups.append((base, files))
    total = sum(f.stat().st_size for _, fs in groups for f in fs)
    if total:
        print(f"  {sum(len(fs) for _, fs in groups)} log files, {total/1e9:.1f} GB (about {max(1, round(total/10e6/60))} min)", file=sys.stderr)
    done = 0
    for base, files in groups:
        for f in files:
            done += 1
            if done % 200 == 0:
                print(f"  ... {done} files", file=sys.stderr)
            found_any = True
            try:
                if f.stat().st_size > 200 * 1024 * 1024:
                    continue
                per_file = {}
                with open(f, "r", encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        # session logs store text JSON-escaped; unescape so keys inside strings are seen
                        if not ANCHOR.search(line):
                            continue
                        t = BASE64_BLOB.sub(" ", line).replace("\\n", "\n").replace('\\"', '"')
                        for typ, v in scan_text(t):
                            per_file.setdefault(fp(v), (typ, v))
                for typ, v in per_file.values():
                    proj = f.parent.name if f.parent != base else ""
                    F.add(str(f), "ai-log", typ, v, detail=f"session log ({proj})" if proj else "AI history")
            except OSError:
                continue
    return found_any


# ---------------------------------------------------------------- 2. folders + git history
def iter_files(root):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS and not d.startswith(".Trash")]
        for fn in fns:
            yield Path(dp) / fn


def scan_folder(root, F, repos):
    for p in iter_files(root):
        name = p.name
        if p.parent.name == ".git":
            continue
        low = name.lower()
        if any(low.endswith(e) for e in TEXT_EXT_SKIP):
            continue
        try:
            st = p.stat()
        except OSError:
            continue
        if st.st_size > MAX_FILE:
            continue
        if SENSITIVE_NAMES.match(name) and not SAFE_ENV_NAMES.search(name):
            F.items.append(dict(where=str(p), kind="file", type="Sensitive file", shown="(file exists)", fp="-",
                                detail=tracked_note(p)))
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if "\x00" in text[:2000]:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if len(line) > 5000:
                line = line[:5000]
            for typ, v in scan_text(line):
                F.add(f"{p}:{i}", "file", typ, v, detail=tracked_note(p))
    for dp, dns, _ in os.walk(root):
        if ".git" in dns:
            repos.add(Path(dp))
        dns[:] = [d for d in dns if d not in SKIP_DIRS]


_tracked_cache = {}


def tracked_note(p):
    """Is this file committed to git? Committed = it is in history and on any remote."""
    d = p.parent
    try:
        r = subprocess.run(["git", "-C", str(d), "ls-files", "--error-unmatch", p.name],
                           capture_output=True, timeout=10)
        if r.returncode == 0:
            return "COMMITTED to git"
        r2 = subprocess.run(["git", "-C", str(d), "rev-parse", "--is-inside-work-tree"], capture_output=True, timeout=10)
        if r2.returncode == 0:
            ig = subprocess.run(["git", "-C", str(d), "check-ignore", "-q", p.name], capture_output=True, timeout=10)
            return "git-ignored (local only)" if ig.returncode == 0 else "not committed (yet)"
    except (OSError, subprocess.TimeoutExpired):
        pass
    return ""


def scan_git_history(repo, F):
    """Secrets in any commit on any branch, including ones deleted later."""
    try:
        proc = subprocess.Popen(["git", "-C", str(repo), "log", "-p", "--all", "--no-color", "--no-ext-diff",
                                 "--format=@@COMMIT %H %ad", "--date=short"],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="ignore")
    except OSError:
        return
    commit, date, cur_file = "", "", ""
    seen = set()
    for line in proc.stdout:
        if line.startswith("@@COMMIT "):
            parts = line.split()
            commit, date = parts[1][:8], parts[2] if len(parts) > 2 else ""
        elif line.startswith("+++ b/"):
            cur_file = line[6:].strip()
        elif line.startswith("+") and not line.startswith("+++"):
            for typ, v in scan_text(line[1:]):
                k = (fp(v), cur_file)
                if k in seen:
                    continue
                seen.add(k)
                F.add(f"{repo} @ {commit} ({date}) {cur_file}", "git-history", typ, v)
    proc.wait()


def remotes(repo):
    try:
        out = subprocess.run(["git", "-C", str(repo), "remote", "-v"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    return sorted({l.split()[1] for l in out.splitlines() if l.strip()})


def github_public(url):
    m = re.search(r"github\.com[:/]([^/]+)/([^/\s]+?)(?:\.git)?$", url)
    if not m:
        return None
    try:
        req = urllib.request.Request(f"https://github.com/{m.group(1)}/{m.group(2)}", method="HEAD",
                                     headers={"User-Agent": "leak-check"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status == 200
    except Exception:
        return False


# ---------------------------------------------------------------- report
ROTATE = {
    "AWS access key": "AWS console > IAM > Users > Security credentials > deactivate + delete the key",
    "AWS secret key": "rotate the matching AWS access key (IAM)",
    "GitHub token": "github.com/settings/tokens > delete",
    "GitHub fine-grained token": "github.com/settings/tokens > delete",
    "Anthropic API key": "console.anthropic.com > API keys > delete",
    "OpenAI API key": "platform.openai.com > API keys > delete",
    "Google API key": "Google Cloud console > APIs & Services > Credentials > regenerate / delete",
    "Stripe live key": "Stripe dashboard > Developers > API keys > roll key (urgent: live money)",
    "Private key": "make a new key pair, replace it everywhere, remove the old public key from servers/GitHub",
    "Telegram bot token": "Telegram > @BotFather > /revoke, then update the app",
    "Slack token": "api.slack.com/apps > your app > reinstall / regenerate token",
    "Hugging Face token": "huggingface.co/settings/tokens > delete",
    "Database URL with password": "change the DB user's password; restrict DB to known IPs",
    "Password/secret in config": "change it in the system it belongs to",
}


def render(F, args, repos_public):
    by_fp = defaultdict(list)
    for it in F.items:
        if it["fp"] != "-":
            by_fp[it["fp"]].append(it)
    out = []
    w = out.append
    ai = [i for i in F.items if i["kind"] == "ai-log"]
    files = [i for i in F.items if i["kind"] == "file"]
    hist = [i for i in F.items if i["kind"] == "git-history"]
    w("# leak-check report")
    w("")
    w("Values are never shown: first 4 characters + length, and a fingerprint (fp) to match the same key across places.")
    w("")
    w(f"- AI session logs: **{len({i['fp'] for i in ai})}** distinct secrets seen by an AI assistant")
    w(f"- Project files: **{len(files)}** hits")
    w(f"- Git history: **{len({i['fp'] for i in hist})}** distinct secrets in past commits")
    if repos_public:
        pub = [u for u, p in repos_public.items() if p]
        w(f"- Public GitHub repos with hits: **{len(pub)}**" + (" - " + ", ".join(pub) if pub else ""))
    w("")

    def section(title, rows, note=""):
        if not rows:
            return
        w(f"## {title}")
        if note:
            w(note)
        w("")
        for r in rows:
            extra = f" - {r['detail']}" if r.get("detail") else ""
            w(f"- [{r['type']}] `{r['shown']}` fp:{r['fp']} - {r['where']}{extra}")
        w("")

    section("1. Seen by an AI assistant (Claude Code / Codex logs on this laptop)", ai,
            "These secrets were inside a chat session, so treat each one as exposed: rotate it. "
            "Deleting the local log does not undo that.")
    section("2. In project files", files)
    section("3. In git history (still there even if the file was deleted)", hist,
            "Anyone with a copy of the repo can read these. Rotate first; rewriting history comes second.")
    # rotate list: unique keys, prioritised
    pri = {"ai-log": 0, "git-history": 1, "file": 2}
    rot = []
    for f_, its in by_fp.items():
        kinds = {i["kind"] for i in its}
        t = its[0]["type"]
        if kinds == {"file"} and all("git-ignored" in (i.get("detail") or "") or "not committed" in (i.get("detail") or "") for i in its):
            continue  # only in a local, uncommitted file: fine where it is
        rot.append((min(pri[k] for k in kinds), t, its[0]["shown"], f_, sorted(kinds)))
    rot.sort()
    if rot:
        w("## Rotate these (make a new one, delete the old)")
        w("")
        for _, t, shown, f_, kinds in rot:
            w(f"- [{t}] `{shown}` fp:{f_} - found in: {', '.join(kinds)}. How: {ROTATE.get(t, 'replace it in the service it belongs to')}")
        w("")
    else:
        w("## Nothing to rotate")
        w("No secret was found in AI logs or git history. Secrets only in git-ignored local files are fine where they are.")
        w("")
    w("Scanned on this laptop only; nothing was sent anywhere" +
      (" (except the public/private check, which sends only repo URLs)." if args.check_public else "."))
    return "\n".join(out), len(rot)


def main():
    ap = argparse.ArgumentParser(description="Find secrets on this laptop, offline. Never prints a secret.")
    ap.add_argument("paths", nargs="*", help="project folders to scan (default: none, AI logs only)")
    ap.add_argument("--no-ai-logs", action="store_true", help="skip Claude Code / Codex session logs")
    ap.add_argument("--no-history", action="store_true", help="skip git history")
    ap.add_argument("--check-public", action="store_true", help="check if repos with hits are public on GitHub (sends repo URL only)")
    ap.add_argument("--report", help="write the redacted report to this file")
    a = ap.parse_args()
    F = Findings()
    repos = set()
    if not a.no_ai_logs:
        print("scanning AI session logs ...", file=sys.stderr)
        if not scan_ai_logs(F):
            print("  no Claude Code / Codex logs found on this laptop", file=sys.stderr)
    for p in a.paths:
        root = Path(p).expanduser().resolve()
        if not root.exists():
            print(f"  not found: {root}", file=sys.stderr)
            continue
        print(f"scanning {root} ...", file=sys.stderr)
        scan_folder(root, F, repos)
    if not a.no_history:
        for r in sorted(repos):
            print(f"scanning git history: {r}", file=sys.stderr)
            scan_git_history(r, F)
    repos_public = {}
    if a.check_public:
        hit_repos = {r for r in repos if any(str(r) in i["where"] for i in F.items)}
        for r in hit_repos:
            for u in remotes(r):
                repos_public[u] = github_public(u)
    text, n_rot = render(F, a, repos_public)
    print(text)
    if a.report:
        Path(a.report).write_text(text + "\n", encoding="utf-8")
        print(f"\n(report saved: {a.report})", file=sys.stderr)
    return 1 if n_rot else 0


if __name__ == "__main__":
    sys.exit(main())
