# Policy reference

A policy is a YAML file (`policy.file` in `mcpshield.yaml`), validated
strictly (a typo is an error, not an ignored key) and **reloaded on save**.
If a new version is invalid, the gateway keeps the last good one and logs why.
No policy file configured means every call is denied.

```yaml
version: 1
default: deny                 # required: allow | deny
default_reason: "..."         # shown to clients when the default decides
approval_timeout_s: 120       # for require_approval rules without their own
rules:                        # first match wins
  - id: fs-read-projects      # shown to clients and in the audit log
    match:                    # glob lists; omitted = any
      identities: ["alice", "ci-*"]
      upstreams: ["filesystem"]
      tools: ["filesystem__read_*"]     # namespaced names, as clients see them
      # prompts: [...]   resources: ["file:///docs/**"]
    when:                     # argument constraints, all must hold
      path: { path: "/home/me/projects/**" }
    time:                     # optional
      days: [mon, tue, wed, thu, fri]
      between: ["09:00", "18:00"]
      tz: Europe/Berlin
    action: allow             # allow | deny | require_approval | redact
    reason: "..."
```

## Matching

A rule **matches** when all of these hold:

1. every selector in `match` matches. A rule that names only `tools` does
   not apply to prompts or resources;
2. every constraint in `when` holds;
3. the time window, if any, contains the current time.

The first matching rule decides. If none matches, `default` decides.

Globs: `*` matches within one `/` segment, `**` across segments, `?` one
character, and `[abc]` / `[!abc]` are character classes.

## Argument constraints

Keys are argument paths (`options.mode` for nested values).

| condition | holds when |
|---|---|
| `exists: true/false` | the argument is present / absent |
| `equals: v` | value == v |
| `in: [..]` / `not_in: [..]` | membership |
| `glob` / `not_glob` | string glob match |
| `path` / `not_path` | the value is an **absolute** POSIX path; after normalising (`..`, `//` collapsed) it matches the glob. `/p/../../etc/passwd` does not match `/p/**`, and relative or `~` paths never match |
| `regex` / `not_regex` | Python `re.search`. `not_regex` also fails for values over 100 000 characters, which are too long to vet |
| `min` / `max` | a number (booleans and numeric strings don't count) within range |
| `max_length` | the string, list or object is at most this long |

Rules for missing and list values:

- **A missing argument fails every condition except `exists: false`.** An
  `allow` rule with constraints therefore never matches a request that
  leaves the constrained argument out.
- **For a list value, every element must satisfy the condition**, and an
  empty list satisfies nothing. This is how `read_multiple_files` is limited
  to a directory.

## Actions

**`allow`** lets the call through.

**`deny`** rejects the call with `-31001`. The client sees the `reason`, and
`data.ruleId` names the rule (`default` when no rule matched).

**`require_approval`** parks the call until a human decides or the timeout
passes (`-31002` denied, `-31003` timed out). Approve with:

```bash
mcpshield approvals list
mcpshield approvals approve <id>                   # or: deny <id> --note "why"
```

The dashboard (M7) shows the same queue. Arguments shown to approvers have
secrets masked.

**`redact`** lets the call through and masks matches in the response
(`content`, `structuredContent`, `contents`, `messages`). The rule needs:

- `redact.patterns`: a list of regexes;
- and/or `redact.builtin: [secrets]`, the DLP detector from M5;
- optionally `replacement`.

## Visibility

Lists (`tools/list` etc.) only show items that **could** be allowed for this
client. An item is hidden when one of these is true:

- the first rule whose selectors apply is an unconditional `deny`;
- no rule applies and the default is `deny`.

Calling a hidden item still returns the policy's denial and reason.

## Testing policies

`mcpshield policy test <requests.yaml>` evaluates sample requests with the
same code the gateway uses. It shows the deciding rule (`-v`: why earlier
rules didn't match) and exits 1 if any `expect:` fails, so policies can be
tested in CI like code. See `policies/tests/default.yaml`.

```yaml
requests:
  - name: path traversal
    identity: local
    tool: filesystem__read_text_file
    arguments: { path: /srv/sandbox/../../etc/passwd }
    at: "2026-12-02T10:00:00+00:00"   # optional, for time windows
    expect: deny
```

## Limits

- Constraints see arguments as sent. The gateway cannot resolve symlinks on
  the upstream's machine, so pair path rules with the upstream's own
  sandboxing.
- Operator regexes run on attacker-controlled input. Avoid nested
  quantifiers (ReDoS).
