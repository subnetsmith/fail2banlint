#!/bin/bash
# Start the real fail2ban with small jail files and check that it behaves the way
# fail2banlint says. Everything lives in temp folders: own socket, no database,
# and a ban action that does nothing, so no firewall is touched.
# Needs fail2ban-server and fail2ban-client. With JAR=fail2banlint.jar set it also
# checks that the tool reports the rule named for each case.
set -u
stock=${STOCK:-/etc/fail2ban}
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT

# check <name> <yes|no: is the sshd jail running?> <yes|no: does -t accept it?> <rule or none> <jail.local text>
check() {
  local d="$root/$1" up=no accepts=no found pid
  mkdir -p "$d/jail.d"
  cp -r "$stock"/{filter.d,action.d,jail.conf,fail2ban.conf} "$stock"/paths-*.conf "$d/"
  touch "$d/auth.log"
  printf '[Definition]\nactionban = true\nactionunban = true\n' > "$d/action.d/nothing.conf"
  printf '[DEFAULT]\ndbfile = None\n' > "$d/fail2ban.local"
  printf "$5" | sed "s#LOG#$d/auth.log#" > "$d/jail.local"

  fail2ban-client -c "$d" -t > "$d/t.out" 2>&1 && accepts=yes
  timeout 20 fail2ban-server -f -c "$d" -s "$d/sock" -p "$d/pid" --logtarget STDOUT start > "$d/out" 2>&1 &
  pid=$!
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
    kill -0 $pid 2>/dev/null || break
    if fail2ban-client -c "$d" -s "$d/sock" status sshd > /dev/null 2>&1; then up=yes; break; fi
    sleep 0.5
  done
  kill $pid 2>/dev/null; wait $pid 2>/dev/null

  found=$4
  if [ -n "${JAR:-}" ]; then
    java -jar "$JAR" --json "$d/jail.local" > "$d/json"
    if [ "$4" = none ]; then
      grep -q '"findings":\[\]' "$d/json" || found="unexpected: $(cat "$d/json")"
    else
      grep -q "\"rule\":\"$4\"" "$d/json" || found="missing"
    fi
  fi
  if [ "$up/$accepts/$found" = "$2/$3/$4" ]; then echo "ok    $1"; else
    echo "FAIL  $1: running=$up (want $2), -t accepts=$accepts (want $3), rule=$found (want $4)"
    tail -5 "$d/out" | cut -c1-300
    touch "$root/failed"
  fi
}

jail='[sshd]\nenabled = true\nbackend = polling\nlogpath = LOG\naction = nothing\n'
check good           yes yes none         "$jail" &
check indented       yes yes none         '[sshd] ; ssh\n  enabled = true\n  backend = polling\n  logpath = LOG\n  action = nothing\n' &
check default-twice  yes yes none         "[DEFAULT]\nbantime = 1h\n${jail}[DEFAULT]\nfindtime = 1h\n" &
check time-sums      yes yes none         "${jail}bantime = 24*60*60\nfindtime = 1h # one hour\n" &
wait
check hash-bool      no  yes hash-comment "${jail/true/true # on}" &
check hash-number    no  yes hash-comment "${jail}maxretry = 5 # five\n" &
check bad-number     no  yes bad-value    "${jail}maxretry = five\n" &
check bad-time       no  yes bad-value    "${jail}bantime = 10mins\n" &
wait
check bad-mask       no  yes ignoreip-bad "${jail}ignoreip = 10.0.0.0/255.0.255.0\n" &
check bare-percent   no  no  percent      "${jail}datepattern = %%Y-%%m-%%d\n" &
check duplicate      no  no  duplicate    "${jail}enabled = true\n" &
check default-on     no  no  default-enabled "[DEFAULT]\nenabled = true\n$jail" &
wait
check no-action      yes yes no-action    "${jail/action = nothing/action =}" &
check old-name       yes no  no-filter    "[ssh]\nenabled = true\n$jail" &
wait
[ ! -e "$root/failed" ]
