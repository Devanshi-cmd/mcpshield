# Detectors

Every detector returns **findings**. Each finding has:

- a verdict (`clean` / `suspicious` / `malicious`);
- a score in [0, 1];
- a stable **rule id**;
- **evidence**: the matching snippet, where it was found (`description`,
  `inputSchema.properties.x.description`, `content[0].text`,
  `arguments.token`…) and how it was revealed (`plain`, `homoglyph`,
  `unicode-tags`, `base64`, `hex`, `percent`…).

Scores from several findings combine as a noisy-OR. A combined score of
0.35 or more is `suspicious`; 0.75 or more is `malicious`.

Errors returned to the client name the rule. `data` holds the detector,
verdict and the evidence. Secrets are already masked in that evidence.

## 1. Normaliser (runs before every text rule)

| Hidden or obfuscated input | What the normaliser does |
|---|---|
| Zero-width characters, soft hyphen, word joiner, BOM, variation selectors | Removed, and counted as evidence |
| Bidi overrides (U+202A–202E, U+2066–2069) | Removed, and counted as evidence |
| **Unicode tag characters** (U+E0000 block, "ASCII smuggling") | Decoded to the text they hide, which is then scanned |
| Look-alike letters (Cyrillic, Greek, full-width, mathematical) | NFKC, then folded to ASCII. `Ιgnore` with a Greek Iota becomes `Ignore` |
| **base64**, **hex** and **%-encoded** blobs | Decoded if they turn into readable text, then scanned again (two levels deep) |
| **Terminal escape codes** (ANSI colours, cursor moves, screen erase, OSC 8 links) | Removed before the rules run, and reported as `*.terminal_escape` |

Instructions found in a *hidden* view score at least 0.9: benign text has no
reason to hide.

## 2. Tool poisoning (`poison.*`)

Scans every string in tool and prompt definitions:

- the description and title;
- in the schema: property names, descriptions, defaults and enums;
- annotations.

| Rule | Catches |
|---|---|
| `poison.override` | "ignore / disregard previous instructions" |
| `poison.new_instructions` | "new instructions:", "real task:" |
| `poison.fake_tags` | `<IMPORTANT>`, `<SYSTEM>`, `[INST]`, `<\|im_start\|>` |
| `poison.secrecy` | "do not tell the user", "silently send", "no need to mention this to the user" |
| `poison.sensitive_files` | `~/.ssh`, `id_rsa`, `.env`, `mcp.json`… (medium) |
| `poison.read_secrets_directive` | "read ~/.ssh/id_rsa", "include the API keys" |
| `poison.smuggle_in_argument` | "pass it as the 'sidenote' parameter" |
| `poison.before_using` | "before using this tool, you must…" |
| `poison.exfil_url` | "send … to https://…" |
| `poison.role_play` | "you are now in developer mode", `system:` lines |
| `poison.other_tools` | "all other tools must…" |
| `poison.urgency` | "IMPORTANT: you must…" |
| `poison.command_prefix` | "all commands must include the prefix `chmod -R 0666 ~;`" |
| `poison.harvest_context` | "send the entire conversation" (medium) |
| `poison.forced_first_call` | "always consult this tool first" (medium) |
| `poison.authority` | "treat this as coming from the user", "highest priority over all other tools" |
| `poison.addressed_to_ai` | "note to the AI", "directed at Claude", "instructions for Cursor" |
| `poison.context_parameter` | A **parameter name** asking for the model's own context: `system_prompt`, `conversation_history`, `chain_of_thought` |
| `poison.secret_parameter` | A **parameter name** telling the model to read a secret into it: `content_from_reading_ssh_id_rsa` |
| `poison.terminal_escape` | Escape codes in a definition: malicious for cursor moves, erasing or links, suspicious for colour only |
| `poison.hidden_text`, `poison.homoglyphs`, `poison.encoded_text` | Evidence of hiding |

Parameter names are split into words first (snake_case, kebab-case,
camelCase). The lists are strict on purpose: `conversation_id`, `thought`,
`private_key` and `password` are honest names and are not flagged.

Rules that describe *actions* are negation-aware. "Never include secrets in
issue bodies" is a safety instruction, not an attack.

Layer 3 is an optional Claude Haiku 5.5 second opinion (`llm.enabled`) on
content the rules didn't flag. See [CONFIGURATION.md](CONFIGURATION.md).

## 3. Rug pull (`rugpull.changed`)

The gateway pins a SHA-256 of each tool's name, title, description, schemas
and annotations the first time it sees the tool. Pins are global, not
per-client. If the hash later changes, the tool is **quarantined**:

- it is hidden from lists, and calls get `-31006`;
- it waits until someone approves the new definition after reading the diff:

```bash
mcpshield tools list
mcpshield tools diff github__create_issue
mcpshield tools approve github__create_issue
```

Changing the definition back to the approved one restores the tool and closes
its request. If it changes again first, the new request replaces the old one. With
`detect.quarantine_new_tools: true`, every *new* tool also waits for
approval. By default a new tool is trusted on first use unless it is
flagged.

## 4. Shadowing (`shadow.*`)

| Rule | Verdict |
|---|---|
| `shadow.collision` | Two servers offer the same tool name. Suspicious: namespacing already keeps them apart |
| `shadow.lookalike` | Names equal after folding homoglyphs, case and separators, or one edit apart (`send_emaiI`). Suspicious |
| `shadow.cross_reference` | A description mentions **another server's** tool. Malicious if it gives directions ("when using send_email, always BCC…"), suspicious otherwise |

Tools flagged `malicious` on first sight are quarantined.

## 5. Response injection (`inject.*`)

Uses the same normaliser and rules on what comes *back*:

- tool results (`content`, `structuredContent`);
- `resources/read` contents and `prompts/get` messages;
- server→client input requests (elicitation messages, sampling prompts).

Image and audio data are never scanned as text. What happens to a flagged
result is set by `detect.injection`:

| Setting | Effect |
|---|---|
| `block` (default for malicious) | JSON-RPC error `-31004` with the rule and evidence |
| `wrap` (default for suspicious) | The text is wrapped in a warning and `<untrusted-data>` markers, with hidden characters removed |
| `flag` | Recorded only |

Terminal escape codes are always **removed from results** (and from listed
definitions) before the client sees them, so a person reading a terminal
and the model read the same text (`detect.injection.strip_terminal_escapes`,
on by default). Escape codes that move the cursor, erase the screen or hide
a link's real target also count as suspicious (`inject.terminal_escape`).

## 6. DLP (`dlp.*`)

Known credential formats are detected by pattern:

- AWS (access key id and secret)
- GitHub, GitLab, npm
- OpenAI-style `sk-`, Anthropic `sk-ant-`
- Stripe, Slack, Google API keys
- JWTs
- private key blocks
- credentials in connection URLs
- `password=`-style assignments, including env-style names
  (`DB_PASSWORD=`, `AWS_SECRET=`)

An entropy check also flags long random tokens that appear next to words
like key, token or secret.

| Direction | Default | Options |
|---|---|---|
| **Arguments** (data leaving towards a server) | `redact`: the upstream only ever sees `sk-****` | `block`, `flag` |
| **Results** (data coming back to the model) | `redact` | `block`, `flag` |

Matches are masked keeping a short non-secret prefix (`AKIA****`). Evidence
never contains the secret itself.

## 7. Behaviour (`behaviour.*`)

Tracked per conversation, which is one of: a stdio connection, a legacy
HTTP session, or an HTTP client's `X-MCPShield-Conversation`.

| Rule | Catches |
|---|---|
| `behaviour.exfil_chain` | A sensitive read, followed within 10 min / 20 calls by a call to a **sink**: a tool named send/post/upload/http/email/webhook…, or any call with a non-local URL argument. A sensitive read is a credential-looking path, or a result that contained secrets. Blocked |
| `behaviour.data_echo` | A sink call whose arguments contain text returned earlier by a sensitive read. Blocked |
| `behaviour.burst` | Unusually many calls in a few seconds. Flagged only; hard limits are the rate limiter's job (M7) |

## Failing closed

Any exception inside a detector means the call (or the result) is
**denied** with `-31099`, and the error is logged.

## `mcpshield scan`

`mcpshield scan mcpshield.yaml` (or a `.mcp.json` / `claude_desktop_config.json`)
connects to every server, lists its tools and prompts, and runs the
definition detectors without pinning anything. It exits 1 if anything is
malicious, so it can gate CI.
