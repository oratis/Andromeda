#!/bin/bash
export DOCKER_HOST=unix://$HOME/.colima/default/docker.sock
cd "$(dirname "$0")" || exit; mkdir -p cap
t(){ perl -e 'alarm shift; exec @ARGV' "$@"; }
A(){ t 30 docker exec andromeda-demo andromeda "$@" 2>&1; }
say(){ echo; echo "===== $*"; }
approve_pending(){ local out=$1 id=""
  for _ in $(seq 1 30); do id=$(A approvals list | awk 'NR==2{print $1}'); [[ "$id" =~ ^[0-9a-f]{8}$ ]] && break; id=""; sleep 1; done
  [ -z "$id" ] && { echo "no pending approval appeared"; return 1; }
  A approvals list > cap/"$out"-list.txt; A approvals show "$id" > cap/"$out"-show.txt
  TTY_TIMEOUT=10 t 40 python3 ptyrun.py approvals approve "$id" | tr -d '\r' > cap/"$out"-approve.txt; tail -2 cap/"$out"-approve.txt
}
say "apply the approved skill change"
t 90 python3 mcp.py andromeda_change_apply '{"change":"86353d41-2a06-444e-b9cb-d662b82d78d5","expected_digest":"1720636e45a4a9e0df6c037f1859c56e21bd364618d82cab46344552474fa337"}' > cap/change-skill-apply.txt 2>&1; head -12 cap/change-skill-apply.txt | cut -c1-200
A change list > cap/change-list-1b.txt; cat cap/change-list-1b.txt
A gen list > cap/gen-list-2.txt; cat cap/gen-list-2.txt
say "change 2: loosen egress"
rm -f change-id.txt
( t 200 python3 changeflow.py egress.json > cap/change-egress.txt 2>&1 ) &
for _ in $(seq 1 20); do [ -s change-id.txt ] && break; sleep 1; done
A change list > cap/change-list-2.txt; cat cap/change-list-2.txt
CH=$(cat change-id.txt 2>/dev/null); A change show "$CH" --diff > cap/change-show-egress.txt 2>&1
approve_pending egress
wait; grep -n "^###\|andromeda:\|\"state\"\|\"direction\"\|\"ring\"\|\"generation\"" cap/change-egress.txt | cut -c1-200
A change list > cap/change-list-3.txt
A gen list > cap/gen-list-3.txt; cat cap/gen-list-3.txt
A gen diff 2 3 > cap/gen-diff.txt 2>&1; head -30 cap/gen-diff.txt
A gen show 3 > cap/gen-show-3.txt 2>&1
say "rollback (operator)"
TTY_TIMEOUT=12 t 40 python3 ptyrun.py gen rollback --previous | tr -d '\r' > cap/gen-rollback.txt; cat cap/gen-rollback.txt
if A approvals list | grep -q pending; then approve_pending rollback; fi
A gen list > cap/gen-list-4.txt; cat cap/gen-list-4.txt
A change list > cap/change-list-4.txt; cat cap/change-list-4.txt
say "the agent's view + probes"
A exec --cwd /workspace -- ls /var/lib/andromeda > cap/probe-state.txt 2>&1; cat cap/probe-state.txt
A exec --cwd /workspace -- curl -sS -m 5 https://example.com > cap/probe-net.txt 2>&1; head -3 cap/probe-net.txt
A exec --cwd /workspace -- id > cap/probe-id.txt 2>&1; cat cap/probe-id.txt
say "audit"
A audit tail -n 40 > cap/audit-tail.txt; tail -16 cap/audit-tail.txt | cut -c1-200
A audit verify > cap/audit-verify.txt; cat cap/audit-verify.txt
A usage > cap/usage.txt; A harness describe > cap/harness.txt; cat cap/harness.txt
echo; echo "===== capture2 finished"
