"""Detection rules for the SIEM, generated for one deployment.

The decoy username prefix is unique to each deployment, so the credential rule has to be
generated locally. Keep that output private: whoever can read it can avoid the decoys.
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path

from .decoys import BAIT_FILES, TRAP_TOOLS

AUTHOR = "Tazzzzzzzzzz"
DATE = "2026-12-27"
NAMESPACE = uuid.UUID("6f1f0f3e-6c0a-4a53-9d53-0d2f4b1f9a11")


def build(prefix: str) -> dict[str, str]:
    """Return {relative path: content} for a decoy username prefix."""
    if not re.fullmatch(r"svc-[0-9a-f]{6}-", prefix):
        raise ValueError("unexpected decoy username prefix")
    paths = sorted(BAIT_FILES)
    traps = sorted(TRAP_TOOLS)
    kql_paths = ", ".join(f'"{p}"' for p in paths)
    leql_paths = "|".join(re.escape(p).replace("/", r"\/") for p in paths)
    yaml_paths = "\n".join(f"            - '{p}'" for p in paths)

    def sigma(title, description, logsource, detection, level, tags, false_positives):
        return f"""title: {title}
id: {uuid.uuid5(NAMESPACE, title)}
status: experimental
description: {description}
author: {AUTHOR}
date: {DATE}
tags:
{chr(10).join(f'    - {t}' for t in tags)}
logsource:
{logsource}
detection:
{detection}
    condition: selection
falsepositives:
    - {false_positives}
level: {level}
"""

    return {
        "kql/decoy_credential_used.kql": f"""// Decoy credential used against a real system
// Only the honeypot ever handed this username out, so any hit is someone using stolen data.
let decoy = "{prefix}";
union isfuzzy=true
    (SigninLogs
        | where UserPrincipalName startswith decoy
        | project TimeGenerated, Source = "Entra ID", Account = UserPrincipalName, IP = IPAddress, Target = AppDisplayName),
    (SecurityEvent
        | where EventID in (4624, 4625, 4768, 4771, 4776) and TargetUserName startswith decoy
        | project TimeGenerated, Source = "Windows", Account = TargetUserName, IP = IpAddress, Target = Computer),
    (Syslog
        | where Facility in ("auth", "authpriv") and SyslogMessage contains decoy
        | project TimeGenerated, Source = "Linux", Account = decoy, IP = HostIP, Target = Computer)
| sort by TimeGenerated desc
""",
        "leql/decoy_credential_used.leql": f"where(destination_account=/{prefix}.*/i OR destination_user=/{prefix}.*/i)\n",
        "sigma/decoy_credential_used.yml": sigma(
            "MCP Honeypot Decoy Credential Used",
            "A username that only the MCP honeypot handed out was used to log on.",
            "    product: windows\n    service: security",
            "    selection:\n        EventID:\n            - 4624\n            - 4625\n            - 4768\n"
            f"            - 4771\n            - 4776\n        TargetUserName|startswith: '{prefix}'",
            "critical",
            ["attack.initial-access", "attack.t1078"],
            "None expected, the account does not exist",
        ),
        "kql/mcp_config_file_probe.kql": f"""// Requests for MCP client config files on your real web servers
// A 200 matters most: the file was there, so rotate every token inside it.
let paths = dynamic([{kql_paths}]);
W3CIISLog
| where csUriStem in~ (paths)
| summarize Requests = count(), Files = make_set(csUriStem), Exposed = countif(scStatus == "200"),
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by cIP, csUserAgent, sSiteName
| sort by Exposed desc, Requests desc
""",
        "leql/mcp_config_file_probe.leql": f"where(url_path=/(?:{leql_paths})/i)\n",
        "sigma/mcp_config_file_probe.yml": sigma(
            "MCP Client Config File Probe",
            "A web client asked for an MCP client configuration file, which often holds tokens.",
            "    category: webserver",
            f"    selection:\n        cs-uri-stem:\n{yaml_paths}",
            "medium",
            ["attack.reconnaissance", "attack.t1595.003"],
            "Internal scanners and your own exposure testing",
        ),
        "kql/honeypot_attack.kql": f"""// Someone used a trap on the honeypot
// Expects the honeypot's JSON log in a custom table called McpHoneypot_CL.
McpHoneypot_CL
| where stage == "attack"
| summarize Actions = count(), Tools = make_set(tool), StolenToken = countif(stolen_token == true),
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by src_ip, client_name
| sort by Actions desc
""",
        "leql/honeypot_attack.leql": "where(stage=attack) groupby(src_ip) calculate(count)\n",
        "sigma/honeypot_attack.yml": sigma(
            "MCP Honeypot Trap Used",
            f"A visitor used a trap tool ({', '.join(traps)}) or a stolen decoy token on the MCP honeypot.",
            "    product: mcp-honeypot\n    service: events",
            "    selection:\n        stage: attack",
            "high",
            ["attack.credential-access", "attack.t1552"],
            "Your own testing of the honeypot",
        ),
    }


def write(prefix: str, out: Path) -> list[Path]:
    written = []
    for name, content in build(prefix).items():
        path = out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        written.append(path)
    return written
