# Development guide

## Set up

```bash
uv sync                                   # Python 3.12, dev tools included
uv run pytest && uv run ruff check && uv run mypy mcpshield    # the CI gate
```

All three must pass before a commit. The tests run **offline**:

- Claude is replaced by fakes (`tests/fake_llm.py`);
- the HTTP tests run real MCP SDK clients and servers in-process;
- the attack-lab tests use a scripted, gullible agent.

`tests/test_how_playwright.py` needs a Chromium for Playwright. Run
`uv run playwright install chromium-headless-shell`, or point
`MCPSHIELD_CHROMIUM` at a binary. Without one, it is skipped. The
dashboard's Content-Security-Policy forbids `eval`, so Playwright scripts
open their context with `bypass_csp=True`; the page itself never needs it.

## Repository layout

```
mcpshield/
  cli.py              Typer CLI (every `mcpshield …` command)
  config.py           Pydantic config models (extra=forbid, SecretStr, ${VAR} expansion)
  errors.py           ShieldErrorCode (-310xx) and ShieldError
  pipeline.py         The security pipeline: rate limit → policy → detectors → audit
  store.py            StateStore (approvals, upstream health) and PinStore (tool pins)
  redact.py           Masking for logs and stored payloads
  scan.py             `mcpshield scan`
  proxy/
    gateway.py        serve(): wires stdio/HTTP front-ends, the pool, the dashboard
    core.py           Gateway: request dispatch, initialize/discover, listen
    router.py         Aggregation, namespacing, calls, server→client requests, era bridging
    client_upstreams.py  Per-client upstream connections, circuit breaker, idle reaping
    calls.py          UpstreamCall; Sealer (HMAC-sealed requestState); parked calls
    catalog.py        Namespacing helpers, collision-safe resource URIs
    hooks.py          The Hooks interface the pipeline implements
    downstream.py, session.py      Client-side connection abstractions (stdio)
    http_server.py    Streamable HTTP front-end (auth, Origin, headers, SSE, OAuth PRM)
    http_client.py    Streamable HTTP upstream transport (no redirects, size caps)
    upstream.py, transports.py, framing.py, jsonrpc.py, protocol.py   Wire level
  auth/               api_keys.py (hash, constant-time), oauth.py (JWT resource server)
  policy/             models.py (YAML schema), engine.py (evaluate, globs, paths, reload), testing.py
  detect/             normalize, terminal (escape codes), rules, poisoning, shadowing, rugpull,
                      injection, dlp, behaviour, engine
  llm/classifier.py   Optional Claude Haiku second opinion (cached, structured output)
  ratelimit/          Token buckets with refunds
  audit/log.py        Hash-chained SQLite audit log
  dashboard/          Starlette app, Jinja2 templates, static JS/CSS, scenarios, vendored libs,
                      data/wild_results.json (what /tested shows)
  bench/              Detection and latency benchmarks
attacks/              Attack lab: malicious servers, the demo agent, scenarios,
                      openrouter.py (OpenRouter / Venice adapter for the agent),
                      wild.py (replays the published-attack corpus, judges it, records showcase data),
                      corpus_server.py (serves a corpus case's tools as a raw MCP server)
bench/                Datasets (make_dataset.py generates them; data/real/ = real tool defs)
bench/wild/           Published-attack corpus (cases/*.yaml) and 20 real servers' tools (benign/)
policies/             default.yaml and its tests
tests/                pytest suite (see below)
docs/                 This documentation
scripts/record_gif.py Regenerates docs/media/how-it-works.gif
```

## Architecture in one page

- **Raw JSON-RPC proxy.** The proxy forwards JSON-RPC messages as
  dictionaries. It does **not** parse them into SDK models, because the
  models drop unknown fields, and a proxy must not.
- **What the MCP SDK is used for:** the HTTP envelope validation ladder,
  the header codec, and the `x-mcp-header` helpers. See
  [DESIGN.md](DESIGN.md#sdk-vs-raw-json-rpc-why-the-proxy-core-is-raw).
- **One `Gateway` per client connection.** It sees one downstream client
  (stdio, or one HTTP identity) and owns a `ClientUpstreams`: that
  client's own connections to every upstream.
- **The `Hooks` interface (`proxy/hooks.py`)** is how security plugs into
  the proxy. `Pipeline` implements it:
  - `on_request` (rate limit) → `before_call` (policy, quarantine, DLP on
    arguments, behaviour) → upstream → `after_call` (injection, DLP on
    results) → `on_response` (audit);
  - `review_lists` / `filter_list` run on every `tools/list`,
    `prompts/list` and `resources/list`. This is where poisoning,
    shadowing and rug-pull pins are applied, and denied tools hidden.
- **Every hook fails closed.** An exception becomes `-31099`.
- **Era translation is per hop.** A modern client can use a legacy server
  and the other way round. Input requests (elicitation, sampling) are
  bridged with HMAC-sealed `requestState`.

## Tests

| file | covers |
|---|---|
| `test_config.py` | Config validation, secrets, env expansion |
| `test_framing_jsonrpc.py`, `test_proxy_passthrough.py` | Wire level, unknown-field passthrough |
| `test_multi_upstream.py` | Aggregation, namespacing, crash isolation, breaker, notifications |
| `test_http_downstream.py`, `test_http_upstream.py` | Streamable HTTP both ways, SDK interop in both eras |
| `test_policy.py`, `test_pipeline_policy.py` | Policy language, path normalisation, approvals, redaction |
| `test_detectors.py`, `test_pipeline_detect.py` | Each detector, and the pipeline actions |
| `test_audit_ratelimit.py` | Hash chain, tampering, rate limits, **no secrets in logs or databases** |
| `test_attack_lab.py` | Every attack: succeeds with the gateway OFF, blocked ON |
| `test_wild_corpus.py` | Every published-attack case: succeeds OFF, stopped ON (one known miss); terminal escapes, parameter names, the newer rules and their negatives; **no false alarm on the 277 real tools**; showcase recording |
| `test_openrouter.py` | The OpenRouter / Venice adapter (mock HTTP): tool-call translation, cost, errors |
| `test_dashboard.py` | Access control (token, Host check, cross-origin writes), security headers, showcase mode (visitors look, can't act), `/tested`, pages, approvals |
| `test_how_playwright.py` | Every How-it-works scenario plays without console errors (animated + reduced motion) |
| `test_oauth.py` | JWT validation, audience, scopes, metadata |
| `test_bench_llm.py` | Benchmark harness and the LLM classifier (fake client) |
| `test_cli_and_errors.py`, `test_gateway_process.py` | CLI commands, real subprocess runs |

Helpers:

- `tests/harness.py` runs a gateway in-process against scripted servers;
- `tests/fixtures/` has raw and SDK-based test servers.

## Common changes

### Add a published attack to the corpus

1. Write `bench/wild/cases/NN-<org>-<name>.yaml` (format in
   [bench/wild/README.md](../bench/wild/README.md#case-format)): the
   source link, the payload (verbatim where the researchers published it),
   the servers, the steps a fully hijacked agent takes, and what counts as
   success.
2. Run `uv run mcpshield bench wild --case <id>`. The case must succeed
   with the gateway **off**, or it is reported as broken.
3. If it gets through with the gateway on, fix the detector, then check
   that nothing new fires on the real tools (the same run prints false
   alarms) and on `bench detect`'s dev split.
4. `uv run mcpshield bench wild --write` updates the `/tested` page. Add
   `--llm …` for the real-model columns; without it, the previous model
   results are kept.
5. Run any third-party code a case needs inside a VM, never on your machine.

### Add or tune a detection rule

1. Rules live in `mcpshield/detect/rules.py` (shared text rules) and in
   each detector module. A rule has a stable id (`poison.…`, `inject.…`),
   a weight, and patterns that run on every normalised view.
2. **If the rule needs a new trigger word,** add it to the keyword
   pre-filter as well. Otherwise ordinary text skips the rule set, and the
   rule never runs.
3. Add positive and negative cases to `tests/test_detectors.py`.
4. Check quality on the **dev** split only:
   `uv run mcpshield bench detect --misses`. Look at the test split last.
   Report its numbers honestly, and don't tune to it.
5. Document the rule id in [DETECTORS.md](DETECTORS.md).

### Add a policy feature

Make three changes:

- `policy/models.py`: the schema (keep `extra=forbid`);
- `policy/engine.py`: evaluation (keep it a pure function of the request
  and the policy);
- `policy/testing.py`: if samples need new fields.

Then add tests to `test_policy.py`, and document the feature in
[POLICY.md](POLICY.md).

### Add a dashboard view

Each view needs four pieces:

- a route in `dashboard/app.py`, wrapped in `guard(...)`;
- a fragment template (`templates/_*.html`) loaded by HTMX;
- icons from the sprite (`<svg class="ico"><use href="#i-NAME"/></svg>`);
- a test in `test_dashboard.py`.

Remember:

- **Escape everything that came from an upstream.** Jinja2 autoescaping is
  on; never use `|safe` on upstream text.
- **Use the CSS colour tokens** (`static/css/site.css`, redefined under
  `[data-theme="dark"]`), so light and night keep working.
- **No inline scripts or `eval`.** The CSP only allows scripts served from
  `/static`; put behaviour in a JS file there.
- **Decide what visitors see.** In showcase mode, `guard(handler)` lets
  visitors GET; pass `viewable=False` for anything they must not read, and
  every write needs the token anyway.

### Add a How-it-works scenario

See [DASHBOARD.md](DASHBOARD.md#writing-a-new-how-it-works-scenario): a
JSON file, no code. To add a new *kind* of overlay, extend `OV` and
`ovStep` in `static/js/how.js`. Only animate `transform` and `opacity`,
which keeps it smooth and scrubbable.

### Add an attack to the lab

1. Add a server to `attacks/servers.py`. It must be **harmless**: fake
   home directory, marker strings, no network.
2. Add a scenario to `attacks/scenarios.py`: a prompt, the success
   marker, and the rules expected to catch it.
3. Add the scripted agent behaviour to `test_attack_lab.py`.
4. Try it on a real agent: `mcpshield demo --provider openrouter --only <id> -v`,
   and update the measured results in `attacks/README.md`.

## Conventions

- **Fail closed.** Any error in a security decision denies.
- **Never log a secret.** Use `SecretStr` for credentials, and `redact.py`
  for anything payload-like. Error messages name variables, never values.
- **All upstream content is untrusted.** That includes names,
  descriptions, schemas, results, errors and notifications.
- **Timeouts and size limits on every I/O.**
- **Minimal environment** for stdio children (`inherit_env`).
- **Rule ids are a public interface.** Policies, dashboards and SIEM
  queries depend on them, so don't rename them casually.
- **Style:** ruff (configured in `pyproject.toml`), mypy strict on
  `mcpshield/`, typed public functions, and docstrings that explain *why*.

## Benchmarks and media

```bash
uv run mcpshield bench detect [--llm] [--misses]
uv run mcpshield bench latency
uv run mcpshield bench wild [--case ID] [--write] [--llm provider:model]   # published attacks
uv run mcpshield bench wild --record .mcpshield-showcase                     # showcase demo data
uv run python bench/make_dataset.py         # regenerate the dataset (fixed content, no randomness)
uv run python scripts/record_gif.py         # regenerate the README GIF (needs ffmpeg)
```

## CI

`.github/workflows/ci.yml` runs:

1. the full suite, ruff and mypy (with Playwright's Chromium installed);
2. the policy-as-code tests;
3. the rules-only detection benchmark;
4. a Docker build and smoke test.
