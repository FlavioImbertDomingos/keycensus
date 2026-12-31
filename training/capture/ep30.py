"""Episode 30: what's new in 0.46.0 (Terraform and OpenTofu plans, and one Ansible playbook for a whole estate).

The scan this episode shows needs no running system: it reads the plan and state in tests/fixtures/terraform,
which OpenTofu wrote, so the episode draws it itself.
"""

import subprocess
import sys

from common import EPISODES, REPO, WORK, Screens, find, seg, term_hl, term_lines, write_episode

EP = "30"
VERSION = "0.46.0"
D = REPO / "docs"
FIX = REPO / "tests" / "fixtures" / "terraform"
OUT = WORK / "terraform-out"
ANSIBLE = REPO / "deploy" / "ansible"

# The scan the screens show: the plan OpenTofu wrote for tests/fixtures/terraform/main.tf
OUT.mkdir(parents=True, exist_ok=True)
CONFIG = OUT / "keycensus.yml"
CONFIG.write_text(f"sources:\n  - name: infra\n    type: terraform\n    paths: [{FIX / 'plan.json'}]\n")
scan = subprocess.run(
    [sys.executable, "-m", "keycensus.cli", "scan", "-c", str(CONFIG), "-o", str(OUT), "-f", "json", "-f", "html"],
    capture_output=True, text=True, cwd=REPO, check=False,
)  # fmt: skip
assert scan.returncode == 0, scan.stderr[-2000:]
shown = scan.stdout.replace(str(OUT), "out").replace(str(CONFIG), "infra.yml")

s = Screens(EPISODES / EP / "screens", EP, f"What's new in {VERSION}")
S = []

S.append(
    seg(
        s.title(
            "KeyCensus training · What's new",
            f"What's new in KeyCensus {VERSION}",
            "Terraform and OpenTofu plans read before they are deployed, and one playbook for a whole estate.",
        ),
        f"""This is what changed in KeyCensus {VERSION}. Two things. KeyCensus can now read infrastructure code, so a
             weak key or an old TLS policy is found in the pull request, before it is deployed. And one Ansible
             playbook scans every kind of device from your own computer, and leaves nothing installed on them.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(REPO / "CHANGELOG.md", f"## {VERSION} ", name="changelog"),
        """Here is the release's changelog entry. The first part is the new source, the second the playbook.""",
        "The changes",
    )
)

S.append(
    seg(
        s.doc(
            D / "COLLECTORS.md",
            "## `terraform`: Terraform and OpenTofu plans and state",
            upto="A `terraform.tfstate`",
            name="source",
        ),  # fmt: skip
        """The new source is called terraform. Terraform or OpenTofu writes the plan as JSON, where the plan
             already runs, usually in CI, and KeyCensus reads that file. It runs nothing itself, so it needs no
             cloud credentials and no Terraform. Pointed at a state file, it reads what the last apply made
             instead.""",
        "Reading a plan",
    )
)

S.append(
    seg(
        s.doc(
            D / "COLLECTORS.md",
            "## `terraform`: Terraform and OpenTofu plans and state",
            upto="The TLS assets go through",
            drop=[],
            name="resources",
            font=21,
        ),  # fmt: skip
        """This table is what it reads. Keys in the cloud key stores and Vault, the certificates Terraform
             makes or requests, and the TLS settings of AWS, Azure and Google load balancers, CDNs and API gateways.
             Where the provider's policy says so, it also knows whether the key exchange is hybrid post-quantum:
             AWS names those policies with P Q.""",
        "What it reads",
    )
)

lines = term_lines("keycensus scan -c infra.yml -o out", shown)
S.append(
    seg(
        s.terminal(
            lines[: find(lines, "more in the report") + 1],
            name="scan",
            highlight=term_hl(lines, "terraform-state", "kept in Terraform state", "accepts TLSv1"),
        ),  # fmt: skip
        """Here it is on a plan OpenTofu wrote for a small estate. A load balancer listener still on AWS's old
             default policy accepts TLS one point oh, and has no post-quantum key exchange. And two private keys
             will sit in the Terraform state in plain text, because Terraform made them.""",
        "A scan",
    )
)

S.append(
    seg(
        s.report(OUT / "report.html", "h2:Findings", height=760, name="report"),
        """In the report each finding names the resource and the setting to change in the code: for the
             listener, the post-quantum policy to put in ssl policy. The private key finding explains why the state
             is the problem, and how to keep the key out of it.""",
        "The findings",
    )
)

S.append(
    seg(
        s.doc(
            ANSIBLE / "README.md",
            "# Scanning every kind of device with Ansible",
            upto="Each Linux and Windows server",
            name="ansible",
        ),  # fmt: skip
        """The second change is the Ansible playbook. One inventory lists every kind of device. Linux servers
             get KeyCensus copied over SSH, run and removed. Windows servers get it in a temporary Python
             environment. Load balancers, VPN gateways and cloud key stores are read from your own computer, over
             their APIs, and every server is also scanned from outside.""",
        "One playbook",
    )
)

S.append(
    seg(
        s.doc(ANSIBLE / "README.md", "### Appliance passwords", upto="`keycensus_url` sets", name="passwords"),
        """Appliance passwords never reach a file. Each one comes from Ansible Vault or from an environment
             variable you set, and the playbook hands it to KeyCensus only for the scan. The config file names the
             variable, not the value, and the playbook's own CI checks that.""",
        "Passwords",
    )
)

S.append(
    seg(
        s.points(
            "Where to go next",
            [
                "The Terraform source: <code>docs/COLLECTORS.md</code>, under terraform",
                "The playbook and every setting: <code>deploy/ansible/README.md</code>",
                "One report for the estate: <code>keycensus-results/all/report.html</code>",
            ],
            name="next",
        ),
        """COLLECTORS dot M D has the terraform source, and the playbook's README has the inventory groups and
             every setting. After a run, one report covers the whole estate. That's all for this release.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "whats-new-in-0-46-0",
        "title": f"KeyCensus training 30: What's new in {VERSION}",
        "description": (
            "KeyCensus 0.46.0 reads Terraform and OpenTofu plans and state: KMS keys, certificates and the TLS "
            "policies of load balancers, CDNs and API gateways, graded before they are deployed, and private keys "
            "Terraform keeps in its state. And one Ansible playbook scans Linux and Windows servers, load balancers, "
            "VPN gateways and cloud key stores from your own computer, leaving nothing installed, in one report."
        ),
        "links": [
            "Changelog: https://github.com/FlavioImbertDomingos/keycensus/blob/main/CHANGELOG.md",
            "Terraform source: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/COLLECTORS.md",
            "Ansible playbook: https://github.com/FlavioImbertDomingos/keycensus/tree/main/deploy/ansible",
        ],
    },
    S,
)
