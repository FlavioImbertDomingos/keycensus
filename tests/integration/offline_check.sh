#!/bin/sh
# Offline proof, run by CI. A `keycensus scan --offline` inside a network namespace with no interfaces, under
# strace, makes no connect, sendto or sendmsg call on an IPv4 or IPv6 socket. The same check, pointed at a
# scan that does try to connect, must catch it (otherwise the check proves nothing). Along the way: the new
# private key rules fire, both signatures verify, and --redact-paths leaves no path behind.
#
# Needs: keycensus on PATH, openssl, ssh-keygen, strace, and sudo (unshare -n needs root on Ubuntu 24.04,
# whose AppArmor blocks unprivileged user namespaces; the scan itself runs as the calling user).
set -eu

KC=$(command -v keycensus)
ME=$(id -un)
W=/srv/kc-offline
H="$HOME/kc-offline-home"
sudo rm -rf "$W"
sudo install -d -m 0755 -o "$ME" "$W"
rm -rf "$H"
mkdir -p "$W/etc" "$W/host2" "$W/repo/.git" "$W/repo/deploy" "$H/.ssh"
cd "$W"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out etc/server.key 2>/dev/null
cp etc/server.key host2/server.key
cp etc/server.key repo/deploy/tls.key
chmod 0644 etc/server.key            # every account can read it: / and /srv are 0755
chmod 0600 host2/server.key repo/deploy/tls.key
ssh-keygen -q -t ed25519 -N "" -f "$H/.ssh/id_ed25519"

cat > local.yml <<EOF
sources:
  - {name: host-a, type: files, paths: [$W/etc, $W/repo]}
  - {name: host-b, type: files, paths: [$W/host2]}
  - {name: laptop, type: files, paths: [$H]}
signing: {private_key_file: $W/sk.pem}
EOF
cat > net.yml <<EOF
sources:
  - {name: web, type: tls, endpoints: ["192.0.2.1:443"], timeout: 2}
EOF

"$KC" keygen --out sk

traced() {  # traced TRACEFILE ARGS...: run keycensus as this user, in an empty network namespace, under strace
  out=$1
  shift
  sudo unshare -n -- sudo -u "$ME" env HOME="$HOME" PATH="$PATH" \
    strace -f -qq -e trace=connect,sendto,sendmsg,sendmmsg -o "$out" "$KC" "$@"
}

echo "== offline scan"
rc=0
traced "$W/offline.trace" scan --offline --redact-paths --redact-map "$W/map.json" -c local.yml -o out -f json \
  -f cbom -f csv -f html -f sarif > scan.log 2>&1 || rc=$?
cat scan.log
test "$rc" = 0
grep -q "offline: no network connection or DNS lookup was attempted" scan.log
if grep -E "sa_family=AF_INET6?[,}]" offline.trace; then
  echo "FAIL: the offline scan touched the network"
  exit 1
fi
echo "ok: no IP traffic ($(wc -l < offline.trace) traced network calls, all local)"

echo "== signatures"
"$KC" verify out --public-key sk.pub.pem --require-ml-dsa

echo "== redaction"
if grep -rl -e "$W" -e "$H" out; then
  echo "FAIL: a path survived --redact-paths"
  exit 1
fi
grep -q '"paths_redacted": true' out/manifest.json
grep -q '"offline": true' out/manifest.json

echo "== findings"
python3 - out/inventory.json <<'EOF'
import json
import sys

inv = json.load(open(sys.argv[1]))
rules = {}
for f in inv["findings"]:
    rules.setdefault(f["rule_id"], []).append(f)
copied = rules.get("private-key-copied", [])
assert len(copied) == 3 and all("3 places" in f["title"] for f in copied), copied
readable = rules.get("private-key-world-readable", [])
assert len(readable) == 1 and "0644" in readable[0]["detail"], readable
nopass = rules.get("private-key-no-passphrase", [])
titles = sorted(f["title"] for f in nopass)
assert titles == ["Private key with no passphrase in a git working tree",
                  "Private key with no passphrase in a home directory"], titles
print("ok:", {k: len(v) for k, v in rules.items() if k.startswith("private-key")})
EOF

echo "== negative control: the same check catches a scan that connects"
traced "$W/net.trace" scan -c net.yml -o out-net -f json > /dev/null 2>&1 || true
grep -qE "sa_family=AF_INET6?[,}]" net.trace
echo "ok: $(grep -cE 'sa_family=AF_INET6?[,}]' net.trace) connection attempt(s) seen and refused by the empty namespace"
rc=0
"$KC" scan --offline -c net.yml -o out-net > refuse.log 2>&1 || rc=$?
test "$rc" != 0
grep -q "type tls talks to a server over the network" refuse.log
echo "ok: --offline refuses the tls source before scanning"
