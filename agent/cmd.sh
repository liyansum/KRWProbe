#!/bin/sh
# cmd.sh <command...> — talk to the probe app's HTTP endpoint.
enc=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(" ".join(sys.argv[1:])))' "$@")
curl -s --max-time 4 "http://127.0.0.1:8899/c?c=$enc" || echo "(no response — is KRWProbe in the foreground?)"
