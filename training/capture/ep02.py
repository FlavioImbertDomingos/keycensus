"""Episode 2: configuration, keycensus init, validate and doctor."""

from common import (
    DEMO_CONFIG,
    EPISODES,
    REPO,
    Screens,
    find,
    hl,
    lines_with,
    seg,
    term_hl,
    term_lines,
    work,
    write_episode,
)

EP = "02"
s = Screens(EPISODES / EP / "screens", EP, "Episode 2 · Configuration")
S = []
EXAMPLE = REPO / "config/keycensus.example.yml"

S.append(
    seg(
        s.title(
            "KeyCensus training · Episode 2",
            "Configuration, init and doctor",
            "One YAML file says what to scan. Three commands help you get it right.",
        ),
        """In this episode you will write a KeyCensus configuration. We will look at how the file is laid
             out, set one up with keycensus init, check it with validate, and use doctor to find out exactly what
             a source could not reach and how to fix it.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.grid(
            "The configuration file",
            [
                "<code>sources</code> · what to scan: the only block you must have",
                "<code>policy</code> · the policy pack: default, or a file of your own",
                "<code>secrets</code> · where credential references are fetched from",
                "<code>applications</code> · which application uses which key",
                "<code>cmdb</code> · owners from a ServiceNow export",
                "<code>usage</code> · key store audit logs: who really used each key",
                "<code>serve</code> · the built-in web server and its authentication",
                "<code>audit</code>, <code>signing</code> · tamper-evident logs and signed scan records",
                "<code>notifications</code>, <code>changes</code> · alerting on what changed",
                "<code>tickets</code> · Jira or ServiceNow",
            ],
            name="blocks",
        ),
        """The configuration is one YAML file. Only the sources block is required. Policy names the policy
    pack, which is default unless you point at your own file. Secrets configures where credential
    references are fetched from. Applications, cmdb and usage describe who owns and uses each key. Serve,
    audit and signing set up the web server and tamper-evident records. Notifications and changes control
    alerting, and tickets connects Jira or ServiceNow. This episode covers sources, policy, secrets and
    applications; the rest each have their own place later in the series.""",
        "The file",
    )
)

out = work("collectors.txt")
S.append(
    seg(
        s.terminal(
            term_lines(
                "keycensus collectors", "\n".join(l if len(l) < 92 else l[:89] + "…" for l in out.split("\n")), cols=200
            ),
            name="collectors",
            font=23,
            cmd="keycensus collectors",
        ),
        """keycensus collectors lists every source type this version knows, with a line on each; files
             and pem are two names for the same one. The type you put in the
             config file must be one of these.""",
        "Source types",
    )
)

init_out = work("ini/init.txt").replace(
    "  source name [files]:   Folders or files with certificates and keys [.]: \n",
    "  source name [files]: payments-certs\n  Folders or files with certificates and keys [.]: /app/demo/certs\n",
)
lines = term_lines("keycensus init -s pem --no-scan", init_out)
S.append(
    seg(
        s.terminal(lines, name="init", highlight=term_hl(lines, "source name", "Folders or files")),
        """The quickest way to a working file is keycensus init. It asks which source types you want, then
             asks for each setting with a sensible default in brackets. Here we set up one files source, called
             payments-certs, that reads a folder of certificates. Init writes the file and then runs doctor on
             it straight away, so you know each source works before your first scan. Without the no-scan flag it
             would run that first scan too.""",
        "keycensus init",
    )
)

S.append(
    seg(
        s.file("keycensus.yml", work("ini/keycensus.yml"), name="init-file"),
        """This is what init wrote. A comment says where to find every setting of every source type: the
             example configuration in the repository. Then the policy, and the source, with its name, its type
             and its one option. If a source needs a credential, init writes the name of an environment
             variable, never the value.""",
    )
)

block, b0 = lines_with(EXAMPLE, "- name: luna-payments", "pci_scope:")
S.append(
    seg(
        s.file(
            "config/keycensus.example.yml",
            block,
            name="source-anatomy",
            first=b0,
            highlight=hl(block, b0, "- name:", "type:", "pin_env"),
            src="config/keycensus.example.yml",
        ),
        """A fuller source looks like this one, a Thales Luna HSM partition over PKCS#11. Every source has
             a name and a type. The name is yours to choose; it appears on every asset the source finds, so
             pick something a colleague will recognise, like luna-payments. The other options belong to the
             type. Here, the vendor's PKCS#11 library, the partition label, and where the PIN comes from.""",
        "Anatomy of a source",
    )
)

S.append(
    seg(
        s.file(
            "config/keycensus.example.yml",
            block,
            name="source-common",
            first=b0,
            highlight=hl(block, b0, "hardware_backed", "fips_validated", "tags:", "pci_scope"),
            src="config/keycensus.example.yml",
        ),
        """Some options are facts only you know. Hardware backed and FIPS validated tell KeyCensus that the
             keys live in a validated module; it will not claim a FIPS level it cannot back with a certificate
             number. Then three options that every source accepts. Tags are added to every asset the source
             finds; use them for site, owner or environment. pci_scope true says every asset from this source is
             in PCI DSS scope. And pci_scope_endpoints, not shown here, takes a list of patterns for sources
             where only some endpoints carry card data. Episode ten covers PCI scope in full.""",
    )
)

S.append(
    seg(
        s.points(
            "Where credentials come from",
            [
                "<code>pin_file: /run/secrets/hsm-pin</code> · a file",
                "<code>pin_env: HSM_PIN</code> · an environment variable",
                "<code>pin_vault: secret/data/keycensus/luna#pin</code> · HashiCorp Vault KV",
                "<code>pin_aws_secret</code>, <code>pin_azure_secret</code>, <code>pin_gcp_secret</code> · the cloud secret managers",
                "<code>pin: ...</code> · inline, the last resort",
            ],
            name="secrets",
        ),
        """Every option that holds a credential, a PIN, a password, a token or a client secret, can point
    somewhere instead of holding the value. Add underscore file for a file, underscore env for an
    environment variable, underscore vault for a Vault KV path, or the AWS, Azure or Google secret manager
    suffixes. They are checked in this order and the first one present wins. An inline value works but is
    the last resort. Values are never logged, and the audit log records only the reference, so you can show
    an assessor which credential a scan used without showing the credential.""",
        "Credentials",
    )
)

sec, s0 = lines_with(EXAMPLE, "# ---- Where *_vault", "#   aws:")
S.append(
    seg(
        s.file("config/keycensus.example.yml", sec, name="secrets-block", first=s0, src="config/keycensus.example.yml"),
        """The secret stores themselves are configured once, at the top of the file, and only the ones you
             reference are contacted. For Vault on a VM or a CI runner, AppRole is the usual choice: a role ID,
             and a secret ID delivered as a response-wrapped token, which is exchanged for a short-lived Vault
             token that can only read the KeyCensus secrets. Inside Kubernetes, use Vault's Kubernetes auth
             instead. The SECRETS document in the repository has the one-time setup script.""",
    )
)

apps, a0 = lines_with(DEMO_CONFIG, "applications:", '- {principal: "*batch*"}')
S.append(
    seg(
        s.file(
            "/config/keycensus.yml",
            apps,
            name="applications",
            first=a0,
            highlight=hl(
                apps,
                a0,
                "- sbom: /app/demo/sboms/payments-api",
                "owner:",
                "uses:",
                "- {source",
                "- {kind",
                "- {principal",
            ),
            src="config/keycensus.demo.yml",
        ),
        """The applications block says which application uses which key. Each entry can point at the
             application's software bill of materials, in CycloneDX or SPDX, which gives its name and version.
             Owner names the team. The uses list holds selectors: by source and name pattern, by tag, by kind,
             or by the principal that is allowed to use the key. KeyCensus also links keys automatically when
             a KMS grant or a Vault policy names the application. Keys nobody claims get an unlinked-asset
             finding, so you can see what has no owner. Episode ten goes deeper into linking and the CMDB.""",
        "Applications",
    )
)

ok = work("validate-ok.txt")
bad = work("validate-bad.txt")
vl = (
    term_lines("keycensus validate -c /config/keycensus.yml", ok)
    + [""]
    + term_lines("keycensus validate -c bad.yml", bad)
)
S.append(
    seg(
        s.terminal(vl, name="validate", highlight=term_hl(vl, "f5-bigipp", "Error")),
        """Before a scan, validate checks the file parses and every source type is known, without
             contacting anything. It also loads the policy pack and prints its version. In the second file, a
             typo in f5-bigip gets a question mark and an error, so a CI job that runs validate on every change
             to the config catches it before the nightly scan does.""",
        "validate",
        deps=[
            {"kind": "cmd", "cmd": "keycensus validate -c config/keycensus.demo.yml"},
            {"kind": "cmd", "cmd": "keycensus validate -c training/estate/bad.yml"},
        ],
    )
)

partial = work("doctor-partial.txt")
dl = term_lines("keycensus doctor -c partial.yml", partial)
den = find(dl, "denied      mounts")
opt = find(dl, "optional")
fix_end = find(dl, "file:", den)
opt_end = find(dl, "file:", opt)
S.append(
    seg(
        s.terminal(dl, name="doctor", highlight=list(range(find(dl, ": partial"), den)), font=24),
        """Doctor is the command you will use most while setting up. It runs each source and explains the
             result. Here the Vault token can read Transit but not the PKI mount. The source is partial: the
             coverage line shows the mounts expected, the ones scanned, and the one denied. KeyCensus never reports a partial source as complete,
             and never treats what it could not see as deleted.""",
        "doctor",
    )
)

S.append(
    seg(
        s.terminal(dl, name="doctor-fix", highlight=list(range(den, fix_end + 1)), font=24),
        """Under denied, doctor names the mount and the exact error Vault returned. It says what that
             means: assets in that part were not inventoried, and ones seen in earlier scans are carried
             forward as not observed, with their findings still open. Then the fix: the capability to add, and
             the file in the repository that already has the right policy.""",
    )
)

S.append(
    seg(
        s.terminal(dl, name="doctor-optional", highlight=list(range(opt, opt_end + 1)), font=24),
        """Optional permissions are reported apart. Listing Vault's ACL policies is not needed to
             inventory keys, but without it KeyCensus cannot say which policy grants which key, so the used-by
             column is empty. Again, doctor gives the one line to add. Doctor exits with code 2 when a source
             failed and 6 when one was partial, and scan has the same check as require-complete, so automation
             can refuse an incomplete inventory.""",
    )
)

S.append(
    seg(
        s.points(
            "Doctor, three ways",
            [
                "<code>keycensus doctor -c keycensus.yml</code> · run the sources now and explain",
                "<code>keycensus doctor -i out/inventory.json</code> · explain an earlier scan, without scanning again",
                "<code>keycensus doctor -c keycensus.yml -s vault --json</code> · one source, machine-readable",
            ],
            name="doctor-modes",
        ),
        """Doctor works three ways. With a config file it runs the sources now. With an inventory file from an
    earlier scan, it explains that scan without touching anything, which is handy when the scan ran in a
    pipeline or on another host. And with source and json flags it checks one source and prints a result
    another tool can read.""",
    )
)

S.append(
    seg(
        s.points(
            "What you have now",
            [
                "A config file with <b>sources</b>, a <b>policy</b>, credential <b>references</b> and <b>applications</b>",
                "<code>validate</code> on every change, <code>doctor</code> until every source says complete",
                "Every setting of every source: <code>config/keycensus.example.yml</code>",
                "Next: the sources, one family at a time, starting with HSMs and key managers",
            ],
            name="summary",
        ),
        """To sum up. A config file lists sources, picks a policy, refers to credentials without holding them,
    and says which application uses which key. Run validate on every change, and doctor until every source
    says complete. Every setting of every source type is in the example configuration file. In the next
    three episodes we go through the sources one family at a time, starting with HSMs and key managers.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "configuration-init-and-doctor",
        "title": "KeyCensus training 2: Configuration, init and doctor",
        "description": (
            "How the KeyCensus configuration file is laid out, how sources and credentials are written, "
            "how applications are declared, and how keycensus init, validate and doctor get every source "
            "to complete."
        ),
        "links": [
            "Example configuration: https://github.com/FlavioImbertDomingos/keycensus/blob/main/config/keycensus.example.yml",
            "Credentials: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/SECRETS.md",
            "Doctor: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/DOCTOR.md",
        ],
    },
    S,
)
