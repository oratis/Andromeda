#!/bin/bash
# Captures real output for the demo scenes. Every step has a time limit.
export DOCKER_HOST=unix://$HOME/.colima/default/docker.sock
cd "$(dirname "$0")" || exit; mkdir -p cap
t(){ perl -e 'alarm shift; exec @ARGV' "$@"; }
A(){ t 30 docker exec andromeda-demo andromeda "$@" 2>&1; }
say(){ echo; echo "===== $*"; }
newsession(){ t 20 docker exec -u lisa andromeda-demo curl -sS --unix-socket /run/andromeda/andromedad.sock -X POST http://localhost/v2/sessions -H 'content-type: application/json' -d "{\"origin\":{\"origin\":\"interactive\"},\"client_ref\":\"web:$1\"}" | python3 -c "import json,sys; print(json.load(sys.stdin)['session']['id'])"; }
approve_pending(){ # wait for a pending item, show it, approve it on a pty
  local out=$1 id=""
  for _ in $(seq 1 30); do id=$(A approvals list | awk 'NR==2{print $1}'); [[ "$id" =~ ^[0-9a-f]{8}$ ]] && break; id=""; sleep 1; done
  [ -z "$id" ] && { echo "no pending approval appeared"; return 1; }
  A approvals list > cap/"$out"-list.txt; A approvals show "$id" > cap/"$out"-show.txt
  TTY_TIMEOUT=10 t 40 python3 ptyrun.py approvals approve "$id" | tr -d '\r' > cap/"$out"-approve.txt; tail -2 cap/"$out"-approve.txt
}
say "git repo in the workspace"
A exec --cwd /workspace -- sh -c 'git init -q --bare /workspace/origin.git && git init -q -b main /workspace/notes && cd /workspace/notes && git config user.email agent@andromeda.local && git config user.name agent && echo "# notes" > README.md && git add . && git commit -qm "first notes" && git remote add origin /workspace/origin.git && git log --oneline'
say "session"; newsession video-demo > sid.txt; cat sid.txt
say "git push through MCP, approved by the operator"
rm -f approval-id.txt
( t 150 python3 flow.py andromeda_exec '{"argv":["git","push","origin","main"],"cwd":"/workspace/notes","wait_seconds":20}' > cap/push-flow.txt 2>&1 ) &
approve_pending push; wait; cat cap/push-flow.txt | cut -c1-400
say "change 1: a skill"
( t 200 python3 changeflow.py skill.json > cap/change-skill.txt 2>&1 ) &
sleep 12; A change list > cap/change-list-1.txt; cat cap/change-list-1.txt
if A approvals list | grep -q pending; then approve_pending skill; fi
wait; cut -c1-600 cap/change-skill.txt
A gen list > cap/gen-list-2.txt; cat cap/gen-list-2.txt
say "change 2: loosen egress"
( t 200 python3 changeflow.py egress.json > cap/change-egress.txt 2>&1 ) &
sleep 12; A change list > cap/change-list-2.txt; cat cap/change-list-2.txt
CH=$(cat change-id.txt); A change show "${CH:0:8}" --diff > cap/change-show-egress.txt 2>&1; A change show "$CH" --diff >> cap/change-show-egress.txt 2>&1
if A approvals list | grep -q pending; then approve_pending egress; fi
wait; cut -c1-900 cap/change-egress.txt
A gen list > cap/gen-list-3.txt; cat cap/gen-list-3.txt
A gen diff 2 3 > cap/gen-diff.txt 2>&1; cat cap/gen-diff.txt | head -30
A gen show 3 > cap/gen-show-3.txt 2>&1
say "rollback (operator)"
TTY_TIMEOUT=12 t 40 python3 ptyrun.py gen rollback --previous | tr -d '\r' > cap/gen-rollback.txt; cat cap/gen-rollback.txt
if A approvals list | grep -q pending; then approve_pending rollback; fi
A gen list > cap/gen-list-4.txt; cat cap/gen-list-4.txt
say "audit, usage, harness"
A audit tail -n 30 > cap/audit-tail.txt; tail -14 cap/audit-tail.txt
A audit verify > cap/audit-verify.txt; cat cap/audit-verify.txt
A usage > cap/usage.txt; A harness describe > cap/harness.txt; A session list > cap/sessions.txt; A services list > cap/services.txt
say "stop / resume"
A stop --reason "demo: something looks wrong" > cap/stop.txt; cat cap/stop.txt
A exec --cwd /workspace -- id -un > cap/exec-while-stopped.txt 2>&1; cat cap/exec-while-stopped.txt
A chat > cap/chat-while-stopped.txt 2>&1; cat cap/chat-while-stopped.txt
TTY_TIMEOUT=10 t 40 python3 ptyrun.py resume | tr -d '\r' > cap/resume.txt; cat cap/resume.txt
sleep 3; A services list; A chat > cap/chat.txt 2>&1; cat cap/chat.txt
echo; echo "===== capture finished"
