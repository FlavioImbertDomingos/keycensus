#!/bin/sh
# keycensus against the atalla-hsm-toolkit's mock HSM, run by CI. Three mock units make one fleet. A key
# inventory is generated on the first unit with command 10, the way a key database is filled after a ceremony.
# Then:
#   1. healthy: three MFKs with the same check digits, matching the ceremony record; every AKB reconciles
#   2. one unit on the wrong MFK (the mock's wrong-mfk scenario): hsm-mfk-mismatch and every key rejected there
#   3. a pending MFK loaded on one unit: hsm-pending-mfk
#
# Usage: atalla_check.sh PATH_TO_atalla_mock.py   (keycensus on PATH; Python with `cryptography`)
set -eu

MOCK=$1
W=$(mktemp -d)
cd "$W"
PIDS=""
cleanup() { for p in $PIDS; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

for i in 1 2 3; do
  MOCK_PORT=170$i MOCK_STATUS_PORT=190$i MOCK_CONTROL_PORT=180$i MOCK_SERIAL=AT1K-00012$i python3 "$MOCK" > "mock$i.log" 2>&1 &
  PIDS="$PIDS $!"
done
for i in 1 2 3; do
  for _ in $(seq 1 50); do
    python3 -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:180$i/mock/health',timeout=1)" \
      2>/dev/null && break
    sleep 0.2
  done
done

python3 - <<'EOF'
import socket
import yaml

def cmd(port, text):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(text.encode())
    buf = b""
    while not buf.rstrip().endswith(b">"):
        buf += s.recv(4096)
    s.close()
    return buf.decode().strip("<>").rstrip("#").split("#")

mfk = cmd(1701, "<9A#KEY#>")[2]
keys = []
for name, header, owner in (("zpk-visa-in", "1PUNE000", "issuing"), ("zpk-mc-out", "1PUNE000", "acquiring"),
                            ("cvk-amex-csc", "1CUNE000", "issuing"), ("mak-switch", "1MUNE000", "switching")):
    reply = cmd(1701, f"<10#{header}#>")
    assert reply[0] == "20", reply
    keys.append({"name": name, "akb": reply[1], "check_digits": reply[2], "owner": owner})
yaml.safe_dump(keys, open("keys.yml", "w"))
open("mfk", "w").write(mfk)
print(f"MFK {mfk}, {len(keys)} keys generated on unit 1")
EOF

MFK=$(cat mfk)
cat > k.yml <<EOF
sources:
  - name: auth-prod
    type: atalla
    hsms:
      - {name: phx-hsm-01, host: 127.0.0.1, port: 1701}
      - {name: phx-hsm-02, host: 127.0.0.1, port: 1702}
      - {name: dal-hsm-01, host: 127.0.0.1, port: 1703}
    expect_mfk_check: $MFK
    key_inventory: $W/keys.yml
EOF

check() {  # check OUTDIR PYTHON-ASSERTIONS
  python3 - "$1/inventory.json" "$2" <<'EOF'
import json, sys
inv = json.load(open(sys.argv[1]))
assets = inv["assets"]
rules = {}
for f in inv["findings"]:
    rules.setdefault(f["rule_id"], []).append(f)
src = inv["sources"][0]
exec(sys.argv[2])
print("ok:", {k: len(v) for k, v in rules.items() if k.startswith(("hsm-", "working-key"))})
EOF
}

echo "== 1. healthy fleet"
keycensus scan -c k.yml -o out1 -f json > scan1.log 2>&1 || { cat scan1.log; exit 1; }
check out1 '
assert src["status"] == "complete", src
mfks = [a for a in assets if a["native_id"].endswith(":mfk")]
assert len(mfks) == 3 and {a["extra"]["serial"] for a in mfks} == {"AT1K-000121", "AT1K-000122", "AT1K-000123"}
assert all(a["extra"]["matches_ceremony"] and a["extra"]["self_test"] == "PASS" for a in mfks)
akbs = [a for a in assets if a["native_id"].startswith("akb:")]
assert len(akbs) == 4 and all(a["extra"]["not_reconciled"] == [] for a in akbs)
assert {a["extra"]["usage"] for a in akbs} == {"PIN encryption key", "card verification key (CVV/CSC)", "MAC key"}
assert not [r for r in rules if r.startswith(("hsm-", "working-key"))], list(rules)
'

echo "== 2. one unit restored from the wrong backup cards"
python3 -c "import urllib.request;urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:1803/mock/scenario/wrong-mfk',method='POST'))"
rc=0
keycensus scan -c k.yml -o out2 -f json > scan2.log 2>&1 || rc=$?
check out2 '
mm = rules["hsm-mfk-mismatch"]
odd = [f for f in mm if f["detail"].startswith("dal-hsm-01")]
assert len(mm) == 1 and len(odd) == 1 and odd[0]["severity"] == "critical", mm  # only the odd unit
nr = rules["working-key-not-reconciled"]
assert len(nr) == 4 and all("dal-hsm-01: rejected" in f["detail"] for f in nr), nr
'
python3 -c "import urllib.request;urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:1803/mock/reset',method='POST'))"

echo "== 3. a pending MFK loaded on one unit"
python3 -c "import urllib.request;urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:1802/mock/load-pmfk',method='POST'))"
keycensus scan -c k.yml -o out3 -f json > scan3.log 2>&1 || true
check out3 '
p = rules["hsm-pending-mfk"]
assert len(p) == 1 and "phx-hsm-02" in p[0]["detail"], p
assert "hsm-mfk-mismatch" not in rules
'
echo "atalla: all checks passed"
