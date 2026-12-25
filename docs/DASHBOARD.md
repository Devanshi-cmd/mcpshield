# Dashboard

The dashboard is a small web app (Starlette, Jinja2, HTMX, and GSAP for
the animations). It shows what the gateway is doing and lets a person act
on it. It starts with `mcpshield run` when `dashboard.enabled` is true, or
on its own with `mcpshield dashboard`. Both read the same audit and state
databases.

All scripts are vendored, so it works offline. Icons are inline SVG from
one sprite (`templates/_icons.html`), and there are no emoji. The look
matches DevSwarm, Engram and the portfolio: neutral greys, self-hosted Inter
and JetBrains Mono, a top bar, a sidebar and one inset panel
(`static/css/site.css` for the shared tokens, `app.css` for the dashboard's
parts, `home.css` for the overview, `how.css` for the animation). The theme
follows the device; the switch in the top bar overrides it, and the browser
remembers the choice.

Every response carries a strict Content-Security-Policy (scripts only from
the dashboard itself, no `eval`, no framing), `X-Frame-Options: DENY`,
`nosniff` and a same-origin referrer policy.

## Logging in

At startup the gateway logs a login URL:

```
Dashboard: http://127.0.0.1:8766/?token=Xq3…
```

Opening it stores the token in an `HttpOnly`, `SameSite=Strict` cookie and
redirects to a clean URL. The token can **approve calls**, so treat it like
a password.

- **Without `dashboard.token`,** a new random token is created at every
  start. Old URLs stop working after a restart.
- **With a configured token** (e.g. `token: ${MCPSHIELD_DASHBOARD_TOKEN}`),
  it is never printed. Open `/?token=<your token>` yourself.

### Built-in protections

| threat | protection |
|---|---|
| Another local user or app guessing the URL | Random 192-bit token, constant-time comparison |
| DNS rebinding (a web page resolving its domain to 127.0.0.1) | On a loopback host, requests whose `Host` header isn't loopback are refused (403) |
| CSRF (a web page posting "approve" for you) | `SameSite=Strict` cookie, and state-changing requests must have a same-origin `Origin` (or be HTMX requests without one) |
| XSS from attacker-controlled text (tool descriptions, results) | Jinja2 autoescaping; the animation engine escapes every string it puts into HTML |

To reach it from another machine, keep it on loopback and use an SSH
tunnel (`ssh -L 8766:127.0.0.1:8766 host`), or put it behind a reverse
proxy with TLS and set `dashboard.public_url` to the address people use
(its host is then accepted, and its origin may post approvals).

### Showcase mode

With `dashboard.public: true`, people without the token can look around,
read-only:

- `/` shows a landing page (what MCPShield is, the seven threats, the
  published-attack results); the operator, signed in, still lands on the
  dashboard. The landing page is also at `/about`.
- every tab, the How it works page and the live feed are viewable, with a
  "Read-only demo" note;
- approval cards show their buttons greyed out, and any POST without the
  token is refused (401), whatever the origin.

**Only turn it on for demo data.** Point `audit.db_path` and `state.db_path`
at a separate folder and fill it with replays of published attacks:

```bash
mcpshield bench wild --record .mcpshield-showcase   # no model, no real traffic
mcpshield dashboard -c mcpshield.showcase.yaml      # public: true, public_url: https://...
```

Each replay goes through a real gateway, so the feed, detections,
quarantined tools and their review cards are genuine decisions, under
several client identities. Run the recording again to refresh the 24-hour
counters, for example hourly from a timer; see
[OPERATIONS.md](OPERATIONS.md#4-a-public-read-only-showcase) for the
reverse proxy and the schedule.

## Header numbers

Four counters for the last 24 hours:

- total decisions;
- allowed;
- flagged or redacted;
- blocked or quarantined.

## Tabs

### Live feed

Every audit record as it happens (server-sent events from
`/events/audit`): time, client identity, method, target (namespaced
tool), outcome badge, rule id and latency. Hover a target to see the
reason. The status dot shows *live* or *reconnecting*.

Outcome colours:

- **green:** allowed or approved;
- **amber:** flagged, redacted or wrapped;
- **red:** blocked, denied or quarantined;
- **purple:** waiting for approval;
- **grey:** an upstream or internal error.

### Approvals

Checks for changes every 2 seconds and redraws only when the queue changed.
Two kinds of cards:

- **Calls held by a `require_approval` rule.** Each shows the client, the
  target, the rule, the arguments and when it times out.
  **Approve** lets the call continue immediately; **Deny** returns
  `-31002` to the client.
- **Tool reviews:** new tools flagged by detectors or held by strict mode,
  and tools whose definition changed (rug pull). A changed tool shows a
  **side-by-side diff**, approved vs current, under *Show full change*.
  Approving pins the new definition and tells clients the list changed.
  Each tool has at most one open request: a newer change replaces the older
  request, and going back to the approved definition closes it.

The CLI has the same powers: `mcpshield approvals …` and
`mcpshield tools …`.

### Detections

Every finding with its evidence: the detector, rule id, verdict (suspicious
or malicious), client, time, and the snippet with the matching part
highlighted. It also shows **where** the snippet was found (description,
schema, result…) and **how** it was revealed. For example, *revealed via
unicode-tags* or *via base64* means the text was invisible or encoded in
the original.

### Upstreams

- **Health per (upstream, client) connection:**
  - status: `up`, `idle`, `down`, or `circuit-open` (the breaker is
    cooling down);
  - transport;
  - protocol era and version;
  - tool count;
  - in-flight calls;
  - consecutive failures;
  - the last error.

  Connections are per client, so one upstream can appear once for each
  identity.
- **Tool pins:** every tool, its status (approved or quarantined), its
  pinned hash, the pending hash if it changed, and the reason.

### Usage

A chart of calls per minute for each client over the last hour, split
into allowed and blocked. Each client also shows its totals: all calls,
blocked, and flagged. This is useful for setting rate limits.

### How it works

An animated, interactive explanation of the gateway. It uses the same
pipeline you are running.

**Scenarios** (the sidebar is grouped the same way):

| # | scenario | shows |
|---|---|---|
| 1 | Normal call | A request through auth → rate limit → policy → detectors → audit → upstream, and the namespaced tool list |
| 2 | Tool poisoning (T1) | Invisible Unicode + base64 revealed by the normaliser; tool quarantined |
| 3 | Rug pull (T2) | SHA-256 pin, a silent change, the lock breaking, the diff |
| 4 | Tool shadowing (T3) | Name collisions, namespacing, a cross-server BCC instruction |
| 5 | Response injection (T4) | An honest server returns attacker text; the result is blocked |
| 6 | Secret leak (T5) | An API key in an argument is masked in flight |
| 7 | Exfiltration chain (T6) | Read-then-send linked on the conversation timeline |
| 8 | Policy & path tricks (T7) | `sandbox/../../etc/passwd` normalised; deny by default |
| 9 | Rate limits (T7) | Token bucket draining; fast `-31005` with a retry hint |
| 10 | Human approval (T7) | The approval card, the click, the call resuming |
| 11 | Audit hash chain (T7) | Records linked by hashes; an edit turns the chain red |

**Threat scenarios 2–9 share one structure:**

1. **Threat card:** who attacks, the attack, *why the model's own
   guardrails miss it*, and what MCPShield does.
2. **Without MCPShield:** the gateway switches off (a "GATEWAY OFF" stamp
   and a dashed direct connection appear). A panel shows the model's
   reasoning word by word. Its safety guardrails check the plan and pass
   it, and the stolen data flies to the attacker.
3. **With MCPShield:** the same attack runs through the pipeline, and the
   stage that stops it lights up with its rule id.
4. **The difference:** a side-by-side summary of both endings and the
   rule that made the difference.

**Controls:**

| control | keys |
|---|---|
| Play / pause | Space |
| Step forward / back (to the end of a step) | → / ← |
| Restart | button |
| Scrub the timeline | slider |
| Speed 0.25× – 4× | slider |

- **Inspector:** click any packet or pipeline stage to see the real
  message (JSON-RPC) or what that stage does, with a link to the docs.
- **Narration:** the *What's happening* panel explains each step in plain
  language.
- **Reduced motion:** if your system asks for reduced motion, the scene
  jumps between the final frames of each step, with the same captions.
- **Deep link:** `/how?scenario=08-policy-path-traversal` opens a
  specific scenario.

**Live mode:** turn on **Live** to animate real traffic instead of
scripted scenarios. Every audit record becomes a packet:

- it takes the real client and upstream names;
- it travels through the pipeline;
- if blocked, it **shatters at the stage that blocked it**, and an error
  returns to the client;
- quarantined tools slide into quarantine.

If traffic arrives faster than it can be animated, packets are batched,
and a counter shows how many were skipped. Run `mcpshield demo -c
mcpshield.yaml --provider openrouter` in another terminal to watch the
attack lab live.

## Tested against (public)

`/tested` shows the results of replaying published MCP attacks
(`mcpshield bench wild --write`, see [bench/wild/README.md](../bench/wild/README.md)):
the score, how each attack is tested, real-model results, and one row per
attack with its source, what MCPShield did and at which point. Attacks a
gateway can't stop by design are listed separately, with the reason.

It is the only page that needs **no token**: it shows only the published
research results shipped with MCPShield, never gateway traffic. The Host
check still applies, and it only answers `GET` and `HEAD`. Visitors who
follow a link to the dashboard get a sign-in page that points back to it.

## HTTP endpoints

All endpoints require the dashboard cookie (or `?token=`).

| method | path | purpose |
|---|---|---|
| GET | `/?tab=live\|approvals\|detections\|upstreams\|usage` | Main page |
| GET | `/how` | How it works |
| GET | `/tested` | Tested against real attacks (**public**, no token) |
| GET | `/about` | The landing page (showcase mode: also at `/` for visitors) |
| GET | `/fragments/{feed,feed/rows,approvals,detections,upstreams,usage}` | HTMX fragments |
| POST | `/approvals/{id}/approve`, `/approvals/{id}/deny` | Decide an approval (same-origin only) |
| GET | `/api/audit?after=SEQ` | Up to 200 audit records after `SEQ` (JSON) |
| GET | `/events/audit?after=SEQ` | Server-sent events: one `audit` event per new record |
| GET | `/api/scenarios` | The list of scenario ids |
| GET | `/docs/{NAME}.md` | The docs linked from tooltips (plain text) |

## Writing a new How-it-works scenario

Scenarios are data, not code: each is a JSON file in
`mcpshield/dashboard/static/scenarios/`, sorted by file name.

```json
{
  "title": "My scenario",
  "summary": "One line shown in the inspector when selected.",
  "group": "The 7 threats",
  "tag": "T1",
  "labels": {"malicious": "calc (evil)"},
  "steps": [
    {"caption": "What the narrator says.", "hold": 1.2,
     "inspect": {"title": "tools/call", "json": {}, "highlight": ["text to mark"]},
     "actions": [ {"do": "packet", "id": "p", "kind": "request", "label": "read_file",
                   "route": ["client:claude-code", "gw.in", "auth", "rate", "policy"]} ]}
  ]
}
```

- **`labels`** renames scene nodes.
- **`group`** and **`tag`** place the scenario in the sidebar.
- **`hold`** pauses at the end of a step (in seconds).

### Actions

By default, actions in a step run one after another. Two keys change that:

- `"with": true` starts an action together with the previous one;
- `"at": "@+=0.6"` places it 0.6 s after the start of the step.

| action | keys | effect |
|---|---|---|
| `packet` | `id, kind (request/response/notification/error), label, route, msg?, dur?, fade?` | A message travelling along `route` |
| `move` | `id, route, dur?, fade?` | Moves an existing packet further |
| `hide` | `id` | Fades out a packet or toast |
| `relabel` | `id, label, flash?` | Changes a packet's label (e.g. after redaction) |
| `shatter` | `id, where` | The packet bursts at an anchor (blocked) |
| `stage` | `stage, verdict (allow/deny/approval/redact/flag), rule?, keep?` | A stage glows and shows a verdict badge |
| `node` | `id, label?, pulse?` | Pulses a client or upstream node |
| `chip` | `text, route, bad?, icon?, fade?` | A small tag moving along a route (tool definitions, stolen data) |
| `toast` | `anchor, text, icon?, verdict?, dx?, dy?, id?, clear?, keep?` | A callout near an anchor |
| `mode` | `mode: off/on` | Gateway OFF (dim, stamp, direct connection) or back ON |
| `attacker` | `show?` | Shows the attacker node |
| `ov` | `id, type, data, pos` | Opens an overlay panel |
| `ov-step` | `id, step, …` | Animates part of an overlay |
| `ov-hide` | `id` | Closes an overlay |
| `wait` | `dur` | Pause |

**Route anchors:**

- clients: `client:claude-code`, `client:claude-desktop`, `client:agent`;
- upstreams: `up:github`, `up:filesystem`, `up:db`, `up:malicious`;
- gateway entry and exit: `gw.in`, `gw.out`;
- pipeline stages: `auth`, `rate`, `policy`, `detect`, `audit`;
- detector chips: `normaliser`, `poisoning`, `shadowing`, `injection`,
  `dlp`, `behaviour`;
- other places: `quarantine`, `attacker`, and `bypass.l` / `bypass.r` (the
  direct connection while the gateway is off).

**Overlay types and their steps:**

| type | steps |
|---|---|
| `threat` | `show` |
| `brain` | `think`, `check`, `act` |
| `outcome` | `show` |
| `normaliser` | `reveal`, `decode`, `match` |
| `lock` | `compute`, `lock`, `break` |
| `diff` | `show` |
| `chain` | `add`, `tamper`, `redden` |
| `timeline` | `event`, `link`, `verdict` |
| `card` | `tick`, `click` |
| `tools` | `show`, `prefix` |
| `rows` | `row`, `flash` |
| `bucket` | `take`, `refill`, `deny` |

The existing scenarios show the `data` each type expects.

**Icons:** use names from `templates/_icons.html` (e.g. `key`, `mail`,
`inbox`, `ban`, `attacker`, `shield`). To add an icon, add a
`<symbol id="i-NAME" viewBox="0 0 24 24">` with stroke paths. Colour comes
from `currentColor`.

**Check your scenario:** run `uv run pytest tests/test_how_playwright.py`.
It plays every scenario to the end, animated and with reduced motion, and
fails on any console error. Update the expected scenario count in that test
when you add one.
