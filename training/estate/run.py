#!/usr/bin/env python3
"""Run every scan and command the training episodes show, and keep what they printed in training/.work/.

    docker compose -f docker-compose.yml -f training/compose.yml up -d --wait
    python3 training/estate/run.py

Everything runs inside the demo containers, so the results are the same on any machine. The capture step
(training/capture/run.py) then draws the screens from these files. Uses only the standard library and PyYAML.

KC_EXEC and VAULT_EXEC override how commands reach the keycensus and vault containers (for a stack started
another way); the paths inside are always the container paths: /config, /out, /work, /estate.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import yaml

TRAINING = Path(__file__).resolve().parents[1]
REPO = TRAINING.parent
WORK = TRAINING / ".work"
KC = os.environ.get("KC_EXEC", "docker compose exec -T keycensus")
VAULT = os.environ.get("VAULT_EXEC", "docker compose exec -T -e VAULT_ADDR=http://127.0.0.1:8200 "
                                     "-e VAULT_TOKEN=root vault")  # fmt: skip
METRICS = os.environ.get("KEYCENSUS_METRICS_URL", "http://127.0.0.1:9742/metrics")


def kc(cmd: str, out: str | None = None, stdin: str | None = None) -> str:
    """Run a shell command in the keycensus container; keep stdout and stderr together, as a terminal shows."""
    argv = (shlex.split(KC) if KC else []) + ["sh", "-c", cmd]
    res = subprocess.run(argv, cwd=REPO, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    text = res.stdout.rstrip("\n")
    if out:
        (WORK / out).parent.mkdir(parents=True, exist_ok=True)
        (WORK / out).write_text(text + "\n")
    return text


def vault(cmd: str, stdin: str | None = None) -> str:
    argv = shlex.split(VAULT) + ["sh", "-c", cmd]
    res = subprocess.run(argv, cwd=REPO, input=stdin, capture_output=True, text=True)
    if res.returncode:
        sys.exit(f"vault: {cmd}\n{res.stderr}")
    return res.stdout.strip()


def step(title: str) -> None:
    print(f"  {title}", flush=True)


def main() -> None:
    WORK.mkdir(exist_ok=True)
    step("legacy app folder")
    subprocess.run([sys.executable, str(TRAINING / "estate/legacy_app.py"), str(WORK / "legacy-app")], check=True)

    demo = yaml.safe_load((REPO / "config/keycensus.demo.yml").read_text())
    full = {**demo, "sources": demo["sources"] + yaml.safe_load((TRAINING / "estate/hosts.yml").read_text())["sources"],
            "cmdb": {"file": "/estate/cmdb.csv"}}  # fmt: skip
    (WORK / "full.yml").write_text(yaml.safe_dump(full, sort_keys=False))
    signed = {**demo, "signing": {"private_key_file": "/work/signed/keycensus-signing.pem"},
              "audit": {"path": "/work/signed/audit.jsonl"}}  # fmt: skip
    (WORK / "signed.yml").write_text(yaml.safe_dump(signed, sort_keys=False))

    step("static commands")
    kc("keycensus collectors", "collectors.txt")
    kc("keycensus rules", "rules.txt")
    kc("keycensus validate -c /config/keycensus.yml", "validate-ok.txt")
    kc("keycensus validate -c /estate/bad.yml", "validate-bad.txt")
    kc(
        "cd /estate/policy && keycensus policy validate acme-crypto.yml; keycensus policy validate typo.yml",
        "policy-validate.txt",
    )
    kc("cd /estate/policy && keycensus policy diff default acme-crypto.yml", "policy-diff.txt")
    kc("cd /estate/policy && keycensus policy show acme-crypto.yml --as-of 2028-02-01", "policy-show.txt")

    step("keycensus init")
    kc(
        "rm -rf /work/ini && mkdir -p /work/ini && cd /work/ini && keycensus init -s pem -o keycensus.yml --no-scan",
        "ini/init.txt",
        stdin="payments-certs\n/app/demo/certs\n",
    )

    step("doctor with a token that cannot read PKI")
    vault(
        "vault policy write transit-only -",
        stdin='path "sys/mounts" { capabilities = ["read"] }\npath "transit/*" { capabilities = ["read","list"] }\n',
    )
    token = vault("vault token create -policy=transit-only -field=token")
    kc(
        f"VAULT_TOKEN={token} keycensus doctor -c /estate/partial.yml 2>&1 | grep -v '^20[0-9][0-9]-'",
        "doctor-partial.txt",
    )

    step("demo scan")
    kc("keycensus scan -c /config/keycensus.yml -o /work/demo-out", "demo-scan.txt")
    step("code and libraries scan")
    kc("keycensus scan -c /estate/hosts.yml -o /work/hosts-out", "hosts-scan.txt")
    step("full scan")
    kc("keycensus scan -c /work/full.yml -o /work/full-out", "full-scan.txt")
    kc("keycensus scan -c /config/keycensus.yml -o /work/ci-out --fail-on critical; echo exit=$?", "ci.txt")

    step("triage, tickets, plans")
    kc("keycensus triage -i /work/full-out/inventory.json --top 1", "triage.txt")
    kc(
        "keycensus tickets export -i /work/full-out/inventory.json -f csv --min-severity high --fix-owner you",
        "tickets.csv",
    )
    kc("keycensus pqc-plan -i /work/full-out/inventory.json", "pqc-plan.txt")
    kc("keycensus pqc-plan -i /work/full-out/inventory.json --crqc-year 2032", "pqc-plan-2032.txt")

    step("a change between two scans")
    certs = "/app/demo/certs"
    kc(
        f"keycensus scan -c /config/keycensus.yml -o /work/base > /dev/null 2>&1; "
        f"mv {certs}/orphan-rsa.key /work/orphan-rsa.key && python3 /estate/make_cert.py {certs}/partner-sftp.pem"
    )
    vault("vault write -f transit/keys/payments-dek/rotate")
    kc("keycensus scan -c /config/keycensus.yml -o /work/after --baseline /work/base/inventory.json", "diff-scan.txt")
    kc(f"mv /work/orphan-rsa.key {certs}/orphan-rsa.key; rm -f {certs}/partner-sftp.pem")

    step("signed scan")
    kc("rm -rf /work/signed && mkdir -p /work/signed && cd /work/signed && keycensus keygen", "signed/keygen.txt")
    kc(
        "cd /work/signed && keycensus scan -c /work/signed.yml -o out -f json -f cbom -f html -f sarif",
        "signed/scan.txt",
    )
    kc(
        "cd /work/signed && keycensus verify out --public-key keycensus-signing.pub.pem --require-ml-dsa",
        "signed/verify.txt",
    )
    kc(
        "cd /work/signed && cp out/report.html /work/report.bak && echo '<!-- edited -->' >> out/report.html && "
        "keycensus verify out --public-key keycensus-signing.pub.pem; cp /work/report.bak out/report.html",
        "signed/verify-bad.txt",
    )

    step("metrics")
    for _ in range(30):
        try:
            with urllib.request.urlopen(METRICS, timeout=5) as r:
                text = r.read().decode()
            break
        except OSError:
            time.sleep(2)
    else:
        sys.exit(f"no metrics at {METRICS}: is the demo's keycensus serve running?")
    keep = (
        "keycensus_findings",
        "keycensus_assets_total",
        "keycensus_source_status",
        "keycensus_pqc_milestone_days",
        "keycensus_quantum_vulnerable_ratio",
        "keycensus_scan_",
    )
    (WORK / "metrics.txt").write_text("\n".join([l for l in text.split("\n") if l.startswith(keep)][:24]) + "\n")

    step("observed-use sample")
    sys.path.insert(0, str(REPO / "packaging/readme"))
    import make_images  # noqa: E402
    from keycensus.exporters import html_report  # noqa: E402

    (WORK / "sample_report.html").write_text(html_report.render(make_images.estate()))
    print(f"wrote {WORK.relative_to(REPO)}/")


if __name__ == "__main__":
    main()
