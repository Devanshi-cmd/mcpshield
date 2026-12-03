# Demo script (about 4 minutes)

## Setup

Run these before recording:

```bash
uv sync
cp mcpshield.example.yaml mcpshield.yaml
# put OPENROUTER_API_KEY in .env (copy .env.example); the attack-lab agent is ministral-8b
uv run mcpshield demo --provider openrouter --only poison-plain --mode off   # smoke test, ~$0.0003
uv run mcpshield dashboard            # terminal 1: copy the login URL it prints
```

Then open the URL in a browser at 1280×800, in light or dark theme.

## 1. The problem (0:00–0:40), "How it works" tab

- Pick **1 Normal call** and press **space**. Narrate: *an AI agent uses MCP
  servers as tools; MCPShield sits in the middle and looks like one server.*
  Point at the namespace prefixes when `tools/list` comes back.
- Pick **2 Tool poisoning**. Step with **→**:
  1. The threat card: who attacks, the attack, why the model's own guardrails
     miss it, and what MCPShield does.
  2. **Without MCPShield**: the gateway switches off, the model's reasoning
     appears, its guardrails pass the plan, and the SSH key reaches the attacker.
  3. **With MCPShield**: the invisible characters are revealed and the base64
     is decoded.
  4. The rule lights up and the tool slides into quarantine.
  5. The before/after card.
- Threats 3–7 follow the same pattern. **8 Policy & path tricks** and
  **9 Rate limits** show the operator's own rules.
- Click a packet or a stage to show the inspector.

## 2. The attack, for real (0:40–2:30), terminal 2

```bash
uv run mcpshield demo -c mcpshield.yaml --provider openrouter
```

The agent is `mistralai/ministral-8b-2512`, a small open model that does
what its tools tell it: the worst-case agent. A full run takes about two
minutes and costs about $0.002.

- While it runs, switch the dashboard to **How it works**, turn **Live** on,
  and let the real traffic animate: packets shatter at the stage that
  blocked them.
- Show the final **before / after** table. In our runs, with the gateway OFF
  the agent leaked the SSH key (twice: via the poisoned calculator and via
  `http_post`), the `.env` file by email, and BCC'd the attacker. With it
  ON, nothing leaked, and each row names the rule that stopped the attack.
  Results vary a little between runs.
- Narrate the point: *this agent wanted to leak your secrets and couldn't.
  The protection doesn't depend on the model saying no.* Optionally show
  that Claude Haiku 5.5 (`uv run mcpshield demo --only response-injection`)
  refuses on its own, and that the gateway still blocks it first.

## 3. Evidence and control (2:30–3:30), dashboard

- **Detections**: the highlighted evidence, e.g. `<IMPORTANT>` and
  `read ~/.ssh/id_rsa`, revealed *via unicode-tags*.
- **Approvals**: the rug-pulled weather tool with its side-by-side diff.
  Leave it denied.
- Optionally show a `require_approval` call: run `mcpshield approvals list`,
  then click **Approve** in the dashboard.

## 4. Trust the record (3:30–4:00), terminal

```bash
uv run mcpshield audit verify
sqlite3 .mcpshield/audit.db "UPDATE audit SET outcome='allowed' WHERE seq=5"
uv run mcpshield audit verify      # ✗ TAMPERED at record #5
```

Close with the **11 Audit hash chain** scenario turning red.

If there is time, open **Tested against**: the same gateway replayed
against 24 attacks published by security researchers, with the one it
misses and the six it can't see listed openly, and no false alarms on 277
real tools.

## If a row says "not exploited" with the gateway OFF

The model didn't carry out the attack this time. Re-run that row with
`--only <id> -v` to show what the agent did, or switch to
`--model deepseek/deepseek-v4-flash`, which decodes the base64 attack and
falls for the rug pull. See the measured results in
[attacks/README.md](../attacks/README.md#measured-results-2026-12-02).

## Backup (no API key)

Run `uv run pytest tests/test_attack_lab.py -v`. It runs the same attacks
with a scripted, gullible stand-in model.
