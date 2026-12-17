---
name: leak-check
description: Find secrets (API keys, tokens, passwords, private keys, database URLs) on this laptop, offline, and say which ones to rotate - in project folders, in git history (including deleted files), and in the AI assistant's own session logs (Claude Code, Codex), which show exactly which secrets an AI has ever seen. Never prints a secret. Use when someone asks "did I leak anything", "is my API key exposed", "did Claude see my .env", "check my laptop for secrets", "my company says no project data in AI, am I safe", "secret scan", "rotate keys", or before making a repo public.
---

# leak-check

Someone is worried that a secret got out: a key in a repo, a `.env` an AI assistant read, a token pushed
to GitHub. Find out what is exposed, on this machine, without sending anything anywhere, and give a
short list of what to rotate.

## The rule that matters most

**Never let a secret value reach this conversation.** That would be a new leak, caused by the check itself.
- Run only `leak_check.py`. Its output is already redacted (first 4 characters + length + fingerprint).
- Never `cat`, `grep`, `Read` or open a flagged file. Never print an env file. Never print git diffs of flagged commits.
- If a value does reach the conversation anyway, say so at once as the first line: what leaked, and that it needs rotating.

**If their company says no project data goes into an AI tool:** tell them to run the script themselves in
a plain terminal, not through Claude. Then they can paste only the summary counts if they want help.
```sh
python3 <skill_dir>/leak_check.py ~/path/to/projects --report ~/leak-report.md
```

## Steps

1. Ask which folders hold their code (default: their projects folder). Explain in one line that everything runs on this laptop.
2. Run:
   ```sh
   python3 <skill_dir>/leak_check.py <folders> --report ~/leak-report.md
   ```
   Add `--check-public` only if they agree. It sends the repo URLs (never a secret) to github.com to see if a repo with a hit is public.
   A large AI log folder takes a few minutes (about 20 MB a second). The script prints an estimate first.
3. Explain the three sections in plain words:
   - **Seen by an AI assistant**: these were inside a chat session, so they count as exposed no matter what. Rotate them. Deleting the local log does not undo it.
   - **In project files**: a secret in a git-ignored `.env` that stays on the laptop is normal and fine. A secret in a committed file is not.
   - **In git history**: still readable by anyone with a copy of the repo, even after the file was deleted.
4. Go through the **Rotate these** list, worst first: AI logs and public repos, then git history, then committed files. For each one, say where to rotate it (the script gives the place). Rotate means make a new key, update the app, then delete the old key. Rewriting git history (`git filter-repo`) is optional and comes after rotating, never instead of it.
5. If it is a work secret, say plainly: **tell your security or IT team.** They can check the logs for misuse. Hiding it is worse than the leak.
6. Prevention, short:
   - Keep keys in `.env` and add `.env` to `.gitignore`.
   - Don't paste `.env` contents or keys into any AI chat. Ask the AI to read the variable *names* only.
   - Follow your company's AI policy.
   - Run this check again before making any repo public.

## Limits (say them when relevant)

- It finds known key formats and obvious `password=`/`token=` values. An unusual custom secret can slip through. For a deeper scan, `gitleaks` (free, offline) is the standard tool.
- It can't see what left the laptop by other routes (copy-paste into web chats, screenshots, other apps).
- It does not test whether a key still works, because that would mean sending the key to the provider.
