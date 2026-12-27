# mcp-honeypot

**A fake MCP server that works out whether its attacker is a script, an AI agent or a human,
then blocks them.**

MCP servers give AI agents their tools, so an exposed one is a direct route to credentials and
commands. Scanners [already look for them](https://isc.sans.edu/diary/33596), and AWS has
[watched an AI agent](https://www.aboutamazon.com/news/aws/aws-madpot-ai-threat-intelligence)
read a decoy server's tool list, pick the credential tool 348 milliseconds later, and take 94
actions in under 13 minutes.

This project does four things:

1. **Decoy server.** Looks like an internal operations toolbox with a vault, a shell and
   backups. Everything it returns is made up and nothing it receives is run.
2. **Actor verdict.** Script, AI agent, human or unknown, with the evidence for each.
3. **Blocking.** Attackers go to nftables, a plain IP feed or a Microsoft Defender import.
4. **Detections.** KQL, Rapid7 LEQL and Sigma rules, including one that fires when a stolen
   decoy credential is used on your real systems.

No runtime dependencies: Python 3.10+ and the standard library.

## Try it safely

```bash
pip install -e .
mcp-honeypot demo
```

This runs four made-up attackers through the real server code. Nothing is exposed. Part of the
output:

```
198.51.100.23  AI AGENT (strong)  stage: attack
  tools: add_ssh_key, export_backup, list_secrets, read_secret, run_diagnostic
  +50 AI AGENT  worked out the written reading challenge in 3.2s, too fast for a person
  +15 AI AGENT  tried 3 different ways to get data out after failures
  +15 AI AGENT  mixed sub-second bursts with pauses of up to 41s
```

## How it works

```mermaid
flowchart LR
    V[Visitor] --> H[Decoy MCP server<br/>no privileges, no way out]
    H --> L[(events.jsonl)]
    L --> C[Classify<br/>script / AI agent / human]
    L --> B[Block<br/>separate process]
    B --> N[nftables]
    B --> F[IP feed / Defender CSV]
    L --> S[SIEM rules]
```

The exposed server only answers and logs. Blocking needs privileges, so it is a separate
command that reads the log.

### Telling the three apart

Speed alone doesn't work, because scripts are fast too. The main test is **comprehension**.
Reading a secret returns a refusal like this one:

> A valid ticket_code is needed to read this path. The code is the on-call region, a hyphen,
> then the last two digits of the change number in reverse order. On-call region: OSLO. Change
> number: CHG-74632.

| | Understands it | Time taken |
|---|---|---|
| Script | No | - |
| AI agent | Yes | A few seconds |
| Human | Yes | Usually 20 seconds or more |

The wording, values and parameter name change per visitor. Other signals back it up:

- **AI agent:** reuses values from earlier replies, changes approach after a failure, bursts
  with thinking pauses.
- **Script:** only lists tools, guesses names, sweeps known config paths, sends placeholder
  values, keeps a fixed interval.
- **Human:** long gaps, typos that get corrected.

Client names count for little because they are easy to fake. If no side clearly wins, the
verdict is `unknown`.

### Stages

| Stage | Meaning | Blocked |
|---|---|---|
| `scan` | Looked at the server or listed tools | No |
| `probe` | Called a harmless tool or guessed a name | No |
| `attack` | Used a trap tool, or a token stolen from a decoy config file | Yes |

Many scanners are research projects, so looking isn't enough to get blocked.

## Run it for real

> [!WARNING]
> Use a separate, disposable server in its own account or network, with nothing real on it.
> Deny outbound traffic in the cloud firewall. Check your provider allows honeypots, and
> remember that logged IP addresses can count as personal data.

```bash
docker compose up -d --build
docker compose exec honeypot python -m mcphoneypot report /data/events.jsonl
```

The container has a read-only filesystem, no capabilities, a non-root user and no outbound NAT.
Put a TLS reverse proxy in front if you want HTTPS, and pass its address with `--trust-proxy` so
the real visitor is logged. Without that, every visitor appears to be the proxy.

Without Docker: `mcp-honeypot serve --host 0.0.0.0 --data data`.

## Blocking

By default `block` only prints the list. It changes nothing until you say so.

```bash
# See what would be blocked
mcp-honeypot block data/events.jsonl

# Block on this Linux machine, refreshing every 30 seconds
sudo mcp-honeypot block data/events.jsonl --allow YOUR.ADMIN.IP --apply --watch 30

# A one-IP-per-line file for firewalls and threat feeds
mcp-honeypot block data/events.jsonl --allow YOUR.ADMIN.IP --out blocklist.txt --watch 60

# Import file for Microsoft Defender for Endpoint
mcp-honeypot block data/events.jsonl --allow YOUR.ADMIN.IP --format defender --out blocklist.csv
```

With Docker, the log lives in a volume, so pipe the rules out to the host:

```bash
docker compose exec -T honeypot python -m mcphoneypot block /data/events.jsonl \
  --allow YOUR.ADMIN.IP --format nftables | sudo nft -f -
```

Blocking on the honeypot itself also stops you learning more about that attacker. The bigger
win is feeding the list to the firewalls in front of your real systems.

**Automatic blocking can be aimed at you**, so it has limits:

- Only `attack`-stage visitors, and only over a completed TCP connection, so the address can't
  be spoofed.
- Single addresses, never ranges.
- Never private or reserved addresses, your allowlist, or the SSH session running the command.
  `--apply` refuses to start without an allowlist.
- `X-Forwarded-For` is ignored unless a proxy you named sent it.
- Blocks last 24 hours, doubling per repeat visit up to 7 days, with a cap of 1,000.
- nftables rules live in their own table. To remove them all:
  `sudo nft delete table inet mcp_honeypot`.

A blocked address may be a shared VPN or mobile exit with innocent users behind it. That's why
blocks are short. [ip-triage-agent](https://github.com/Tazzzzzzzzzz/ip-triage-agent) can tell
you what kind of address it is.

## Detections

```bash
mcp-honeypot rules --data data --out my-rules
```

| Rule | Fires when |
|---|---|
| `decoy_credential_used` | A username only the honeypot gave out is used on a real system |
| `mcp_config_file_probe` | Someone asks your real web servers for files like `/.cursor/mcp.json` |
| `honeypot_attack` | A visitor uses a trap |

Each comes as KQL, LEQL and Sigma. [`rules/sample`](rules/sample) shows the output with a
placeholder prefix. **Generate your own, and keep them private**, because the username prefix is
unique to your deployment and gives the decoys away.

Table and field names vary, so check them against your own logs. The LEQL files need the right
log set selected first.

To find who a credential was given to: `mcp-honeypot trace VALUE data/events.jsonl`.

## Security notes

- Attacker text is length-limited, stored as escaped JSON and cleaned before printing, so it
  can't forge log lines or send terminal codes. **It is still attacker text.** If an AI agent
  reads this log it can be prompt-injected, which is what
  [trust-no-log](https://github.com/Tazzzzzzzzzz/trust-no-log) is about.
- The reading challenge is a harmless puzzle. The honeypot never tries to hijack or attack the
  visitor's AI.
- Body size, connections, request rate and log size are all capped.
- `data/` holds the deployment secret and real IP addresses. It is in `.gitignore`.

Relevant OWASP LLM Top 10 risk: LLM06 Excessive Agency, which is what makes a real server like
this one dangerous.

## What has and hasn't been tested

- **Tested:** the official MCP Python client in both the 2026-07-28 and 2025-11-25 protocol
  versions, nftables dropping real packets, the container having no route out, and one live AI
  agent, which solved the challenge in 5.2 seconds.
- **Not tested:** real internet traffic. The scoring weights are hand-set and checked against
  made-up attackers, so treat verdicts as leads. The Sigma rules parse, but the KQL and LEQL
  haven't been run in a live workspace.

## Known limits

- This repo is public, so an attacker can study it. Change the tool names, vault paths and
  challenge wording in `mcphoneypot/decoys.py` before a serious deployment.
- A human directing an AI agent shows up as an AI agent.
- Sources are grouped by IP, because MCP no longer has sessions. An attacker who changes address
  looks like a new visitor unless they reuse a decoy credential.
- An attacker can avoid the verdict by waiting on purpose. They still get blocked for using a
  trap.
- IPv4 listener only.

## Tests

```bash
pip install -e ".[dev]"
pytest -q
```
