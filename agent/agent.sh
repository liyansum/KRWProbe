#!/bin/sh
# agent.sh <command...> — one round trip to the injected KRWAgent.
# Picks whichever queue directory the agent actually created.
Q=""
for d in /var/minis/workspace/agent/queue /var/minis/attachments/agent/queue; do
    [ -d "$d" ] && Q="$d" && break
done
[ -n "$Q" ] || Q=/var/minis/workspace/agent/queue
mkdir -p "$Q" 2>/dev/null

n=$(date +%s%N)
f="$Q/$n.cmd"
printf '%s\n' "$*" > "$f"
i=0
while [ $i -lt 120 ]; do
    if [ -f "$Q/$n.out" ]; then cat "$Q/$n.out"; exit 0; fi
    sleep 0.05
    i=$((i+1))
done
echo "timeout (queue=$Q)"
exit 1
