# Demo script (about 4 minutes)

## Setup

Run these before recording:

```bash
uv sync
cp mcpshield.example.yaml mcpshield.yaml
# put ANTHROPIC_API_KEY in .env (copy .env.example); the attack-lab agent is Claude Haiku 5.5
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
uv run mcpshield demo -c mcpshield.yaml
```

- While it runs, switch the dashboard to **How it works**, turn **Live** on,
  and let the real traffic animate: packets shatter at the stage that
  blocked them.
- Show the final **before / after** table. With the gateway OFF the agent
  leaked the SSH key, the `.env` key and the attacker's BCC; with it ON, each
  row names the rule that stopped the attack.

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

## Backup (no API key)

Run `uv run pytest tests/test_attack_lab.py -v`. It runs the same attacks
with a scripted, gullible stand-in model.
