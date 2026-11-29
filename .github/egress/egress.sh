#!/usr/bin/env bash
# Runner egress monitor (TT-01 improvement 4). GitHub's own runner tools only: tcpdump on the runner.
#   start: record every DNS lookup and every new outbound TCP connection made by the job (including
#          from containers), in the background.
#   stop:  list the hosts the job contacted, compare them with .github/egress/allowlist.txt, write the
#          result to the job summary. EGRESS_ENFORCE=1 fails the job on any host not on the list;
#          the default (0) only reports, so a baseline can be learned before enforcing.
# Why: in TT-01 a tampered Action exfiltrated tokens to an unknown host. A job that only ever talks to
# GitHub and its package registries makes such a call stand out.
set -u
D="$(cd "$(dirname "$0")" && pwd)"; LOG="${RUNNER_TEMP:-/tmp}/egress.log"; PID="${RUNNER_TEMP:-/tmp}/egress.pid"
case "${1:-}" in
  start)
    command -v tcpdump >/dev/null || sudo apt-get install -y -qq tcpdump >/dev/null
    sudo sh -c "tcpdump -i any -n -l -tt 'udp port 53 or (tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn)' > '$LOG' 2>/dev/null & echo \$! > '$PID'"
    sleep 1; echo "egress monitor started" ;;
  stop)
    [ -f "$PID" ] && sudo kill "$(cat "$PID")" 2>/dev/null; sleep 1
    python3 "$D/report.py" "$LOG" "$D/allowlist.txt" ;;
  *) echo "usage: egress.sh start|stop"; exit 2 ;;
esac
