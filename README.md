# leak-check

A small Claude Code skill and a plain Python script for one worried question: **did any of my secrets get out?**

It checks your laptop, offline, in three places:

1. **The AI assistant's own session logs** (Claude Code, Codex). These show exactly which API keys, tokens
   and passwords an AI assistant has ever seen. Most secret scanners don't look here.
2. **Your project folders**: `.env` files, configs, private key files, and whether each one is committed to git.
3. **Git history**: keys that were committed once and "deleted" later are still there.

Then it gives one list: **rotate these**, worst first, with where to rotate each one.

It never prints a secret. Every value shows as `sk-p**** (56 chars)` plus a short fingerprint, so you
can see that the key in your `.env` is the same one that turned up in a chat log, without the key ever
being shown.

Built for a friend whose company had just banned putting project data into AI tools. He wanted to
know if anything had already leaked.

## Run it (no install, Python 3 only)

```sh
git clone https://github.com/varshilgandhi/leak-check-skill
python3 leak-check-skill/skill/leak-check/leak_check.py ~/projects --report ~/leak-report.md
```

**If your company doesn't allow project data in AI tools, run it like this, in a plain terminal.** No AI
is involved, and nothing leaves the laptop.

Options:
- `--check-public`: check whether repos with hits are public on GitHub. This sends only the repo URL.
- `--no-ai-logs`, `--no-history`: skip those parts.
- Exit code 1 if anything needs rotating (handy for CI or a pre-push check).

## As a Claude Code skill

```sh
cp -r leak-check-skill/skill/leak-check ~/.claude/skills/
```
Then ask: *"Check my laptop for leaked secrets"*. The skill runs the script and explains the results in
plain words. It is told never to open a flagged file, so the secrets stay out of the chat.

## What it catches

AWS, GitHub, GitLab, Anthropic, OpenAI, Google, Slack, Stripe, Twilio, SendGrid, Hugging Face, npm,
Telegram and Discord tokens, Azure storage keys, private keys, database URLs with passwords, JWTs, and
`password=` / `secret=` / `token=` values in configs. It also flags sensitive files (`.env`, `*.pem`,
`id_rsa`, `credentials.json`, `.npmrc`...). Placeholders like `your_api_key_here`, `changeme`
and `os.environ[...]` are ignored.

## Limits

- Pattern-based: an unusual custom secret can slip through. For a deeper scan of a single repo, [gitleaks](https://github.com/gitleaks/gitleaks) is the standard free tool.
- It can't see secrets that left by other routes (pasted into web chats, screenshots).
- It does not test if a key still works, because that would mean sending it to the provider.
- Rotating is the fix. Deleting a log or rewriting history afterwards is cleanup, not a fix.

MIT licensed.
