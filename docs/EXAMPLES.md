# Examples: what KeyCensus can do for you

Six questions people ask, with the command that answers each one and what it prints. You can run all of them
from a clone of this repository, without scanning anything of yours first:

```bash
git clone https://github.com/FlavioImbertDomingos/keycensus.git
cd keycensus
pip install keycensus
```

The servers are made up (`shop.example`, `server1`, `server2`), and their inventories are in
[`examples/`](examples). The problems in them are ordinary ones, the kind a first scan finds. On your own
systems the first step is a scan: [INSTALL](INSTALL.md) for one machine, or the
[Ansible playbook](../deploy/ansible/README.md) for several servers at once.

KeyCensus only reads and reports. Where it prints commands, a person reads them and runs them.

- [Is my website ready for post-quantum?](#is-my-website-ready-for-post-quantum)
- [What should I fix on my servers, and in what order?](#what-should-i-fix-on-my-servers-and-in-what-order)
- [What should I fix first? Ask an AI assistant](#what-should-i-fix-first-ask-an-ai-assistant)
- [What does NIST's 2027 date affect?](#what-does-nists-2027-date-affect)
- [What do I show the board?](#what-do-i-show-the-board)
- [Is there weak cryptography in my code?](#is-there-weak-cryptography-in-my-code)

## Is my website ready for post-quantum?

The shop's site runs behind an old reverse proxy. It supports only a draft of post-quantum key exchange that
browsers have dropped, so every visitor gets the classical one, x25519. The first scan says so:

<!-- output: keycensus merge web=docs/examples/web-before -o out/before -->
```text
1 scan(s), 1 source(s), 1 asset(s) -> out/before
findings: critical=0, high=0, medium=1, low=0, info=0

Nothing needs fixing today. No critical, high or medium problems were found, apart from the quantum planning below.
Plan first: The one connection checked does not protect its traffic against future quantum computers yet, so traffic recorded today could be read later.
Checked: The one source scanned in full.
```

The fix is one upgrade of the proxy, to a version with the final standard, X25519MLKEM768. After it, a second
scan, and `diff` shows that the problem is gone:

<!-- output: keycensus diff docs/examples/web-before/inventory.json docs/examples/web-after/inventory.json --format review -->
```markdown
## KeyCensus

New findings: 1 (1 info). Fixed: 1.

### New findings

- **info** `hybrid-key-exchange`: shop.example:443: TLS key exchange X25519MLKEM768 is hybrid: allowed, but temporary

### Fixed

- `quantum-vulnerable-key-exchange`: shop.example:443: TLS key exchange x25519 is quantum-vulnerable
```

The one new line is information. A hybrid key exchange is right for today, and a note that it is a step on the
way.

To check a site of your own, put its name in a config file and scan it:

```yaml
# site.yml
sources:
  - name: website
    type: tls
    endpoints: ["www.example.com:443"]
```

```bash
keycensus scan -c site.yml -o out/site
```

## What should I fix on my servers, and in what order?

Two servers, scanned one by one: seven Docker images between them and three SSH keys. `merge` makes one report.
Six separate findings say that an OpenSSL is too old, and the report makes them one job with a line per image:

<!-- output: keycensus merge docs/examples/server1 docs/examples/server2 -o out/all -->
```text
2 scan(s), 4 source(s), 10 asset(s) -> out/all
findings: critical=0, high=6, medium=2, low=9, info=0

5 problems to fix now. 6 high findings, in 1 step. Most serious: Update 5 Docker images with an OpenSSL past its end of support.
Plan ahead: 3 of 3 keys and certificates use RSA, elliptic-curve or similar cryptography, as almost every system does today. A future quantum computer could break it, so NIST disallows new use of P-256, Ed25519 and other small curves after 2027, and of RSA and larger curves after 2032.
Checked: All 4 sources scanned in full.

what to fix, in order:
  1. [high] Update 5 Docker images with an OpenSSL past its end of support
       ankane/pgvector:latest on server2
       blog-site:latest on server1
       docker.elastic.co/kibana/kibana:8.12.2 on server2
       shop-api:latest on server1
       shop-site:latest on server1, server2
  2. [low] Remove or update 1 Docker image no container uses
       traefik:v3.3 on server1
```

Open `out/all/report.html` and go to "What to fix, step by step". Each image has its own line there, with what
to change and, for a service in a Docker Compose file, the commands.

![The step in the report: five images, each with what it carries, where it is, what uses it and what to do](img/what-to-fix.png)

Images that hold data, such as the database here, get no commands. The line says to back up first and which
image to move to.

## What should I fix first? Ask an AI assistant

`keycensus mcp` gives an assistant read-only tools over the same inventory ([MCP.md](MCP.md) has the setup). Ask
it "What should I fix first, and how?" and it calls `what_to_fix`. Part of the answer it gets back:

<!-- output: mcp: what_to_fix {"min_severity": "high"} | "name": "blog-site.."in_use" -->
```json
     "name": "blog-site:latest",
     "where": [
      "OpenSSL 3.3.3"
     ],
     "on": [
      "server1"
     ],
     "what_to_do": "Built on nginx 1.27.5. In its Dockerfile, change the FROM nginx line of the final stage to nginx:stable-alpine (or nginx:stable). Then rebuild and recreate the container.",
     "commands": [
      "# on server1\n# after you change the FROM line in the Dockerfile; without that, nothing is updated\ncd /opt/shop && docker compose build --pull blog && docker compose up -d --no-deps blog"
     ],
     "used_by": [
      "blog"
     ],
     "in_use": true
```

The assistant can explain the step, put it in your words or help you plan the evening. It cannot run anything
through KeyCensus, which has no tool that changes a system.

Other questions that work well:

- "Is this inventory complete? What could the scan not see?"
- "Write a ticket for the worst finding, with the steps and how to check it is done."

## What does NIST's 2027 date affect?

On 30 December 2026 NIST published new dates. Curves under 384 bits, such as P-256 and Ed25519, are not allowed
after 2027. RSA and the larger curves have until the end of 2032. Ask the assistant "Which of my keys does the
2027 date affect?" and it calls `pqc_plan`:

<!-- output: mcp: pqc_plan {"milestone": "small-curves-2027"} | "asset_list"..   ] -->
```json
   "asset_list": [
    {
     "id": "kc-581b07970f5d",
     "name": "deploy@laptop",
     "kind": "key",
     "display_algorithm": "Ed25519-256",
     "source": "server2: keys",
     "applications": []
    },
    {
     "id": "kc-98cd0e7628c3",
     "name": "deploy@laptop",
     "kind": "key",
     "display_algorithm": "Ed25519-256",
     "source": "server1: keys",
     "applications": []
    }
   ]
```

One person's SSH key, on both servers. The RSA key `backup@nas` is not in the list, because it has five more
years. Without an assistant, the same list is in the report under "Post-quantum readiness". The dates and where
they come from are in [PQC-TIMELINE.md](PQC-TIMELINE.md).

## What do I show the board?

Some answers can only come from a vendor: what signs the firmware of a relay, or when a VPN gateway will support
the new algorithms. [`examples/vendors.yml`](examples/vendors.yml) lists four of them, with who was asked, when,
and who chases the answer. `board` puts that together with the scan on one page:

<!-- output: keycensus board -i out/all/inventory.json --vendors docs/examples/vendors.yml -o out/board --as-of 2027-01-04 -->
```text
We don't know yet: 353
  353 of the 357 devices in the vendor list, where 3 vendors have not answered.
Affected by NIST's 2027-12-31 date: 2 (2 yours, 0 a supplier's)

Vendors, earliest deadline first:
  2026-06-30 (passed)  Relay vendor (Ana): No answer: unknown. Start planning the replacement. Stop if they answer.
  2027-04-30  VPN vendor (Joao): No answer yet. Joao takes it to the vendor's account manager.
  2027-06-30  Log search vendor (nobody named): Not asked. Someone sends the question now.
  2027-09-30  HSM vendor (Ana): On track. Check that it is delivered.

To decide:
  1. Fund a replacement plan for Relay vendor: no answer in time. Planning is not a decision to buy.
  2. Name one person for Log search vendor.
```

The relay vendor's date has already passed. Replacing 340 relays takes 18 months, so to be done by the end of
2027 the work had to start in June 2026. Open `out/board/board.html` for the page itself, and see
[BOARD.md](BOARD.md) for the vendor list.

## Is there weak cryptography in my code?

[`examples/shop-code/checkout.py`](examples/shop-code/checkout.py) is a small checkout service with three
mistakes that real code has and one key to plan for. A scan reads the code and does not run it:

<!-- output: keycensus scan -c docs/examples/code.yml -o out/code | what to fix -->
```text
what to fix, in order:
  1. [high] AES in ECB mode
       AES/ECB in shop-code: checkout.py:14
  2. [high] RSA-1024 is below the strong-cryptography minimum
       RSA-1024 in shop-code: checkout.py:19
  3. [medium] Code uses MD5
       MD5 in shop-code: checkout.py:10
```

The P-256 signing key is not in this list. It belongs in the plan for 2027, and the findings in the
report have it. In CI, the same scan can comment on a pull request or fail it
([CI.md](CI.md)).

## Where to go next

For someone who is not an engineer, [Try KeyCensus, step by step](Try-KeyCensus.pdf) takes about 30 minutes, on a
Mac or on Windows. The [training guide](KeyCensus-training-guide.pdf) goes through each part step by step, and the
[training videos](../videos_training/README.md) show it on screen. To add an example, edit
[`examples/build.py`](examples/build.py) and this page, then run `python docs/examples/build.py`. The tests run
every command here and fail when an output no longer matches.
