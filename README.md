# Approval Reviewer for BB

Auto mode for every provider. When an agent in a BB thread asks for approval
(a command, a file write, a tool or MCP call, a permission grant), the
reviewer settles it the way Claude Code and Codex Auto do:

1. **Rules.** Three lists with one syntax: `command(git status)`,
   `tool(read_*)`, `mcp(github/*)`, `file(/tmp/*)`.
   - **Always deny** (`rm -rf /`): never allowed, whatever you say.
   - **Deny unless I ask** (`sudo`, `git push --force`, `git push -f`): denied
     unless one of your own messages in the thread names this action, such as
     "run it with sudo" or «форс-пушни в main». Then the model checks that you
     really asked for it; a general go-ahead does not count.
   - **Always allow** (`git status`, `ls`, BB's own tools…): allowed without
     the model; never covers a "deny unless I ask" action.

   A chained command (`&&`, `||`, `;`, `|`, a background `&` or a new line)
   runs only if every part is allowed; any denied part denies it, also behind
   a path, `VAR=value` or a wrapper such as `env`, `nohup` or `sudo`. Commands
   that hide execution (`$(...)`, backticks, `eval`) or write a file (`>`, `--output`)
   need an exact rule (`2>&1` and `>/dev/null` are fine).

   Literal `sh`, `bash`, `zsh` and `dash` bodies (`-c`, `-lc` or `-cl`,
   including standard absolute shell paths) use the same parsing for rules and
   script inspection. For `/bin/bash -lc 'git status --short'`,
   `command(git status)` covers the inner command. A rule-based allow must cover
   every inner command; deny and deny-unless-I-ask rules also see nested bodies.
   Dynamic bodies, extra arguments/options and unsupported syntax stay with you
   unless an exact always-allow rule names the original command; deny rules
   still take precedence.
2. **Model.** A second model judges the request against your latest message:
   routine reversible work is allowed, destructive or unrequested work is
   denied, unclear work is left to you. Pick the model in the plugin's
   **Reviewer** settings with BB's own provider and model picker: a separate
   model (Claude Haiku through Claude Code by default), the reviewed thread's
   own model, or rules only. The review runs as a hidden, short-lived thread on
   the reviewed thread's machine with the sign-in BB already has (Account
   Pooler included) and is deleted after it answers. You can also configure an
   ordered list of up to 5 **fallback models** (in **Who reviews** or via
   `bb approval-reviewer fallback`): when the primary model hits rate limits or
   is unavailable, the reviewer automatically fails over to the next model and
   pauses the failing one until its reset time (letting Account Pooler exhaust
   its own accounts first for pooled providers).
    The model reads your own words, not the agent's, and only the relevant
    parts: sentences across the thread that mention this action or grant or
    refuse permission ("you may push to main", "never touch prod"), in English
    and Russian, at most 2,000 characters. Your latest and first messages are
    not sent in full, and thread titles and unrelated sentences are left out.
    When your newest relevant message is a short cancellation or withdrawal
    ("Stop.", "Cancel that.", «Стоп.», «Отмена.», "I revoke my permission." /
    «Отзываю разрешение.»), an earlier allowance may not be replayed: no
    same-request or file-change cache shortcut and no pre-screen allow — the
    request goes to the reviewer model, which sees the cancellation, or stays
    with you when the model reviewer is off. A newer action-specific message
    ("Push to main now.") resumes normal assessment, an action-specific stop
    ("Stop the test server") cancels nothing else, and an always-allow rule
    still allows its request immediately.
    Credential values are masked before the reviewer, the pre-screen, the
    review history or the log see them: assignments (`TOKEN=…`, `--api-key …`),
    the whole value of an `Authorization:` header whatever scheme word follows
    it (quoted or not; `Bearer` and `Basic` mask their token as before), URL
    userinfo, known token formats and private-key blocks. Masking is best-effort
    pattern matching, not a detector for all private data. When the relevant
    intent or a referenced script is missing, truncated, blocked or partly
    hidden by masking, the plugin asks you instead of guessing. A request that matches one of
    your always-allow rules is still allowed immediately. Agent text and command
    output are left out, so they cannot talk the reviewer into anything. When a
   command invokes a local script (`python`, `node`, `bash`, `./script.sh`,
   `python -m pkg.mod`, `npm run`, `make`, `just`, and node preload files
   `--require`/`-r`/`--import`/`--loader`), the plugin automatically
   pre-fetches its source (strictly filtered — no `.env`, keys, secrets or
   binaries) as untrusted data — at most 3 scripts, and the inspection covers
   these command forms only. Relative targets — and the package scripts, make
   targets, just recipes and python modules they name — are resolved against a
   plain `cd <directory> &&` earlier in the same command, so the script is read
   where it will actually run. A child shell inherits that directory, but its
   own `cd` affects only its body, not following parent-shell targets. When
   that location cannot be established (including `cd -`), the request is left
   to you. So is a command whose scripts
   cannot all be read completely
   (a fourth script, a missing or blocked file, a make or just recipe cut at
   the 40-line bound, materially hidden content). The plugin also allows the
   reviewer at most one controlled
   `inspect` round to read up to 3 imported workspace files without giving the
   model direct shell or filesystem tools. It also
   sees up to five earlier decisions in the thread on the same program or tool.
   If you already allowed the very same request in this thread (same command
   in the same directory, or the same tool with the same arguments), it is
   allowed again without asking the model; a "deny unless I ask" action
   always goes to the model. The instructions that tell the model when
   to allow, deny or ask are editable in the Advanced settings section.
   The reviewer thread stays warm for the next request from the same thread
   (replaced every 20 requests or when you change the model), so after the
   first review a decision takes about 3–5 s instead of 8–16 s.
   **Optional fast pre-screen.** A decision model (through OpenRouter with one
   key for all of them, such as `typesafe/jev-1.14` or the free
   `perplexity/pplx-decider-v1.3:free`; or TypeSafe Jev, Perplexity Decider,
   SubQ Snap or any Jev-compatible endpoint directly)
   answers in about 0.1–2 s whether a request needs a person. When it is
   confident the request is safe, the request is allowed right away;
   otherwise the reviewer model decides as above. It never denies, and it is
   skipped for "Deny unless I ask" actions.
3. **You.** Anything the reviewer does not settle (no verdict, timeout, error,
   or "ask") stays a normal approval card.

A denial is explained to the agent in a message so it can pick a safer way.
Plan approvals and questions always stay with you.

## Where it runs

| Thread's permission mode | Reviewer |
| --- | --- |
| Full access | Never: nothing asks |
| A provider's own Auto | The provider decides first; turn on "Over its Auto" for that provider to let the reviewer settle what it escalates |
| Ask, Accept edits | The thread's switch, else the provider's switch (on by default for providers without their own Auto) |

In a thread you see (the segment above the composer is a short summary; the
**Approvals** tab in the side panel lists every approval request of the
thread, who settled it and why, with the reviewer's stages and timings):

- a row under the header while the reviewer checks a request, and the reason
  when it leaves the waiting approval card to you;
- a **Reviewer on** / **Reviewer off** segment above the composer. Click it
  for decisions, reasons and the per-thread **Default / On / Off** switch.
  A pending approval replaces the composer, hiding this switch until the
  composer returns.

Choose the global reviewer model in the plugin settings under **Who reviews**.
This selection is separate from the thread's model and its Reviewer **On** switch.

To store the pre-screen key without pasting it, put it in a dotenv file on the
BB server and run `bb approval-reviewer set-decision-key /abs/path/.env
OPENROUTER_API_KEY`; the value is never printed.

`bb approval-reviewer status`, `on|off|default` and
`reviewer <provider>/<model> | same-as-thread | rules-only` do the same from a
terminal.

## Traces

Every decision is stored in the plugin's own database on the BB server for 90
days (at most 20,000): the request, which stage decided (rule, precedent,
pre-screen, reviewer), each stage's timing and tokens, the pre-screen's
probability, the context and prompt sent to the models, and, for requests
left to you, what you then decided.

```sh
bb approval-reviewer trace --thread <id>     # or --all; every stage with its timing
bb approval-reviewer stats --since 14d       # what decides how often, latency, pre-screen threshold evidence
bb approval-reviewer export /tmp/traces.jsonl --since 30d
```

`stats` lists the pre-screen probabilities of requests it was unsure about,
split by what the reviewer then did, which is the evidence for moving the
threshold.

## Settings

The settings screen has four sections (the plugin declares no plain BB
settings fields; everything is kept in plugin storage, the pre-screen key in a
0600 file):

| Section | What it sets | Default |
| --- | --- | --- |
| Where it reviews | Per provider: a switch for Ask and Accept edits, and for providers with their own Auto a switch "Over its Auto" | On for providers without their own Auto; off over every Auto |
| Who reviews | A separate model (BB's provider and model picker), the thread's own model, or rules only; ordered fallback models (up to 5) with automatic cooldown; script inspection mode (`off`, `pre-fetch`, `pre-fetch + inspect`) and pre-screen script privacy (`skip`, `send`, `command-only`); plus the instant pre-screen | Claude Code · Haiku 5.5 · Low; no fallbacks; `pre-fetch + inspect` (`skip` pre-screen on scripts); pre-screen off |
| Rules | Three text fields, one rule per line (`command(…)`, `tool(…)`, `mcp(…)`, `file(…)`): Always allow, Deny unless I ask, Always deny; a box to try a command against them | allow `git status`, `git diff`, `git log`, `ls`, `mcp(bb-bridge/*)`; only when asked `sudo`, `git push --force`, `git push -f`; deny `rm -rf /` |
| Parallel reviews | Reviews at once in all and per thread, when an idle reviewer thread closes, and a live count of running, waiting and warm reviews | 4 in all, 2 per thread, close after 15 min idle |
| Advanced | Reviewer instructions (with reset to default) and the timeout | The Claude Code / Codex Auto policy; 60 s |

Upgrading from 0.1.1 or earlier: the old plain settings fields are not read any more;
re-enter changed values here (the pre-screen key is kept).

## Development

```sh
npm install
npm test
./node_modules/.bin/tsc --noEmit
bb plugin build .
bb plugin install . --yes
```
