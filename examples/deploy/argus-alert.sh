#!/bin/sh
# Example --on-drift hook: forward argus findings (JSON on stdin) to a webhook.
# Install as /usr/local/bin/argus-alert and put the URL in /etc/argus/webhook (mode 600).
#
# Works with Slack/Discord-style incoming webhooks; swap the payload shape for anything else.
set -eu

url=$(cat /etc/argus/webhook)
findings=$(cat)

summary=$(printf '%s' "$findings" | python3 -c '
import json, sys
d = json.load(sys.stdin)
lines = [f"argus: {len(d[\"findings\"])} change(s) on {d[\"root\"]}, worst {d[\"worst\"]}"]
for f in d["findings"][:10]:
    lines.append(f"[{f[\"severity\"].upper()}] {f[\"kind\"]} {f[\"path\"]}")
print(json.dumps({"text": "\n".join(lines)}))
')

curl -fsS -m 20 -X POST -H 'Content-Type: application/json' --data "$summary" "$url" >/dev/null
