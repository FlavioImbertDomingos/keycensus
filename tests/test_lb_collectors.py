"""F5 BIG-IP (iControl REST) and NetScaler (NITRO) collectors, against responses shaped like the vendors' API
references: field names as documented, values as the appliances format them."""

import base64
import hashlib
import json
import re

import responses
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from keycensus import doctor, identity
from keycensus.analysis.policy import Policy, evaluate
from keycensus.collectors import build
from keycensus.collectors.f5 import common_name, fingerprint_sha256
from keycensus.collectors.netscaler import nitro_time, signature_hash

from .conftest import make_cert, pem, source
from .test_cyclonedx17 import validator17  # noqa: F401

F5 = "https://bigip.example.com"
NS = "https://adc.example.com"


def _colon_fp(cert) -> str:
    h = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest().upper()
    return "SHA256/" + ":".join(h[i : i + 2] for i in range(0, 64, 2))


def _f5_cert(name, cert, partition="Common", bundle=False, key_type="rsa-public", size=2048, curve="none"):
    return {
        "kind": "tm:sys:file:ssl-cert:ssl-certstate", "name": name, "partition": partition,
        "fullPath": f"/{partition}/{name}", "certificateKeyCurveName": curve, "certificateKeySize": size,
        "createTime": "2025-02-03T10:11:12Z", "expirationDate": int(cert.not_valid_after_utc.timestamp()),
        "expirationString": cert.not_valid_after_utc.strftime("%b %d %H:%M:%S %Y GMT"),
        "fingerprint": _colon_fp(cert), "isBundle": "true" if bundle else "false",
        "issuer": cert.issuer.rfc4514_string(), "keyType": key_type,
        "serialNumber": format(cert.serial_number, "x"), "subject": cert.subject.rfc4514_string(),
        "subjectAlternativeName": "DNS:shop.example.com, DNS:www.shop.example.com",
    }  # fmt: skip


F5_VERSION = {"kind": "tm:sys:version:versionstats", "selfLink": "https://localhost/mgmt/tm/sys/version?ver=17.1.1.3",
              "entries": {"https://localhost/mgmt/tm/sys/version/0": {"nestedStats": {"entries": {
                  "Build": {"description": "0.0.5"}, "Date": {"description": "Fri Mar  8 16:07:05 PST 2024"},
                  "Edition": {"description": "Point Release 3"}, "Product": {"description": "BIG-IP"},
                  "Title": {"description": "Main Package"}, "Version": {"description": "17.1.1.3"}}}}}}  # fmt: skip
NS_VERSION = {"errorcode": 0, "message": "Done", "severity": "NONE",
              "nsversion": {"installedversion": False, "version": "NetScaler NS14.1: Build 29.72.nc, Date: Jun 20 "
                            "2025, 07:11:38   (64-bit)", "mode": "1"}}  # fmt: skip


def _f5_mock(monkeypatch, cert, extra_certs=(), profiles=True, virtuals=True, version=True):
    monkeypatch.setenv("F5P", "pw")
    if version:
        responses.add(responses.GET, f"{F5}/mgmt/tm/sys/version", json=F5_VERSION)
    else:
        responses.add(responses.GET, f"{F5}/mgmt/tm/sys/version", status=401, json={"code": 401})
    responses.add(responses.POST, f"{F5}/mgmt/shared/authn/login",
                  json={"username": "keycensus", "token": {"token": "TOK123", "timeout": 1200}})  # fmt: skip
    certs = [_f5_cert("shop.crt", cert), _f5_cert("ca-bundle.crt", cert, bundle=True), *extra_certs]
    responses.add(responses.GET, f"{F5}/mgmt/tm/sys/file/ssl-cert", json={"items": certs})
    keys = [
        {"name": "shop.key", "partition": "Common", "fullPath": "/Common/shop.key", "keySize": 2048,
         "keyType": "rsa-private", "securityType": "normal", "createTime": "2025-02-03T10:11:12Z"},
        {"name": "pay.key", "partition": "Payments", "fullPath": "/Payments/pay.key", "keySize": 384,
         "keyType": "ec-private", "curveName": "secp384r1", "securityType": "fips"},
    ]  # fmt: skip
    responses.add(responses.GET, f"{F5}/mgmt/tm/sys/file/ssl-key", json={"items": keys})
    if profiles:
        client = {"items": [{"name": "shop-clientssl", "partition": "Common", "fullPath": "/Common/shop-clientssl",
                             "certKeyChain": [{"name": "shop", "cert": "/Common/shop.crt", "key": "/Common/shop.key",
                                               "chain": "none"}]},
                            {"name": "pay-clientssl", "partition": "Payments", "fullPath": "/Payments/pay-clientssl",
                             "cert": "/Common/default.crt", "key": "/Payments/pay.key"}]}  # fmt: skip
        responses.add(responses.GET, f"{F5}/mgmt/tm/ltm/profile/client-ssl", json=client)
        responses.add(responses.GET, f"{F5}/mgmt/tm/ltm/profile/server-ssl", json={"items": []})
    else:
        for kind in ("client-ssl", "server-ssl"):
            responses.add(responses.GET, f"{F5}/mgmt/tm/ltm/profile/{kind}", status=401,
                          json={"code": 401, "message": "Authorization failed"})  # fmt: skip
    if virtuals:
        vs = {"items": [
            {"name": "vs_shop", "fullPath": "/Common/vs_shop", "destination": "/Common/10.1.1.10:443",
             "profilesReference": {"items": [{"name": "http", "fullPath": "/Common/http", "context": "all"},
                                             {"name": "shop-clientssl", "fullPath": "/Common/shop-clientssl",
                                              "context": "clientside"}]}},
            {"name": "vs_shop_v6", "fullPath": "/Common/vs_shop_v6", "destination": "/Common/2001:db8::10.443",
             "profilesReference": {"items": [{"name": "shop-clientssl", "partition": "Common",
                                              "context": "clientside"}]}},
            {"name": "vs_pay", "fullPath": "/Payments/vs_pay", "destination": "/Payments/10.2.2.20%2:443",
             "profilesReference": {"items": [{"fullPath": "/Payments/pay-clientssl", "context": "clientside"}]}},
        ]}  # fmt: skip
        responses.add(responses.GET, f"{F5}/mgmt/tm/ltm/virtual", json=vs)


@responses.activate
def test_f5_certificates_keys_and_virtual_servers(monkeypatch):
    _, cert = make_cert("shop.example.com", days_valid=400)
    _f5_mock(monkeypatch, cert)
    res = build(source("lb", "f5-bigip", url=F5, username="keycensus", password_env="F5P")).run()
    assert res.error is None and res.status == "complete", (res.error, res.coverage.to_dict())
    by = {a.native_id: a for a in res.assets}
    assert set(by) == {"/Common/shop.crt", "/Common/shop.key", "/Payments/pay.key"}  # the bundle is skipped

    c = by["/Common/shop.crt"]
    assert c.kind == "certificate" and c.name == "shop.example.com" and c.algorithm == "RSA" and c.key_size == 2048
    assert c.fingerprint_sha256 == hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    assert c.expires.timestamp() == int(cert.not_valid_after_utc.timestamp()) and c.state == "active"
    assert c.self_signed and c.extra["sans"] == ["shop.example.com", "www.shop.example.com"]
    assert c.location == "bigip.example.com /Common/shop.crt" and c.extra["partition"] == "Common"
    assert c.extra["virtual_servers"] == ["/Common/vs_shop", "/Common/vs_shop_v6"]
    assert {u["id"] for u in c.used_by} == {"/Common/vs_shop", "/Common/vs_shop_v6"}
    assert "on /Common/10.1.1.10:443" in next(u["via"] for u in c.used_by if u["id"] == "/Common/vs_shop")

    k = by["/Common/shop.key"]
    assert k.key_type == "private-key" and not k.hardware_backed and k.exportable and k.extra["in_clear"]
    assert [u["id"] for u in k.used_by] == ["/Common/vs_shop", "/Common/vs_shop_v6"] and k.state == "active"
    p = by["/Payments/pay.key"]
    assert (p.algorithm, p.key_size, p.curve) == ("EC", 384, "P-384")
    assert p.hardware_backed and p.exportable is False and "in_clear" not in p.extra
    assert [u["id"] for u in p.used_by] == ["/Payments/vs_pay"]

    cpe = "cpe:2.3:a:f5:big-ip_local_traffic_manager:17.1.1.3:*:*:*:*:*:*:*"
    assert c.extra["bigip_version"] == "17.1.1.3" and c.extra["bigip_build"] == "0.0.5"
    assert all(a.extra["cpe"] == [cpe] for a in res.assets)
    login = responses.calls[0].request
    assert json.loads(login.body) == {"username": "keycensus", "password": "pw", "loginProviderName": "tmos"}
    assert all(c.request.headers.get("X-F5-Auth-Token") == "TOK123" for c in responses.calls[1:])
    assert all(c.request.method == "GET" for c in responses.calls[1:])  # read-only after the login


@responses.activate
def test_f5_profiles_refused_is_optional_and_doctor_names_the_role(monkeypatch):
    _, cert = make_cert("shop.example.com")
    _f5_mock(monkeypatch, cert, profiles=False, version=False)
    res = build(source("lb", "f5-bigip", url=F5, username="keycensus", password_env="F5P")).run()
    assert res.error is None and res.status == "complete"
    assert all(not a.used_by and "cpe" not in a.extra for a in res.assets)
    assert set(res.coverage.optional_denied) == {"ltm/profile/client-ssl", "ltm/profile/server-ssl", "sys/version"}
    effect, fix = doctor.optional_fix("f5-bigip", "ltm/profile/client-ssl")
    assert "used_by" in effect and "Auditor" in fix.action and fix.file == "deploy/f5/README.md"


@responses.activate
def test_f5_login_refused_fails_the_source_and_basic_auth_skips_the_token(monkeypatch):
    monkeypatch.setenv("F5P", "pw")
    responses.add(responses.POST, f"{F5}/mgmt/shared/authn/login", status=401,
                  json={"code": 401, "message": "Authentication failed."})  # fmt: skip
    res = build(source("lb", "f5-bigip", url=F5, username="keycensus", password_env="F5P")).run()
    assert res.error and "login failed: 401" in res.error
    d = doctor.diagnose({"name": "lb", "type": "f5-bigip", "error": res.error, "status": "failed",
                         "coverage": res.coverage, "assets": 0})  # fmt: skip
    assert any("Auditor role" in (p.fix.action if p.fix else "") for p in d.problems), d

    responses.reset()
    _, cert = make_cert("shop.example.com")
    _f5_mock(monkeypatch, cert)
    res = build(source("lb", "f5-bigip", url=F5, username="keycensus", password_env="F5P", auth="basic",
                       include_bundles=True)).run()  # fmt: skip
    assert res.error is None and len(res.assets) == 4
    assert not any(c.request.url.endswith("/authn/login") for c in responses.calls)
    assert responses.calls[0].request.headers["Authorization"].startswith("Basic ")


@responses.activate
def test_f5_paging_and_a_page_that_fails(monkeypatch):
    from keycensus.collectors import f5

    monkeypatch.setattr(f5, "PAGE", 2)
    monkeypatch.setenv("F5P", "pw")
    responses.add(responses.POST, f"{F5}/mgmt/shared/authn/login", json={"token": {"token": "T"}})
    certs = [_f5_cert(f"c{i}.crt", make_cert(f"c{i}")[1]) for i in range(3)]
    url = f"{F5}/mgmt/tm/sys/file/ssl-cert"
    responses.add(responses.GET, url, json={"items": certs[:2]},
                  match=[responses.matchers.query_param_matcher({"$top": "2", "$skip": "0"})])  # fmt: skip
    responses.add(responses.GET, url, json={"items": certs[2:]},
                  match=[responses.matchers.query_param_matcher({"$top": "2", "$skip": "2"})])  # fmt: skip
    keys = f"{F5}/mgmt/tm/sys/file/ssl-key"
    responses.add(responses.GET, keys, json={"items": [{"name": f"k{i}.key", "fullPath": f"/Common/k{i}.key",
                                                        "keyType": "rsa-private", "keySize": 2048}
                                                       for i in range(2)]},
                  match=[responses.matchers.query_param_matcher({"$top": "2", "$skip": "0"})])  # fmt: skip
    responses.add(responses.GET, keys, status=503, body="busy",
                  match=[responses.matchers.query_param_matcher({"$top": "2", "$skip": "2"})])  # fmt: skip
    for kind in ("client-ssl", "server-ssl"):
        responses.add(responses.GET, f"{F5}/mgmt/tm/ltm/profile/{kind}", json={"items": []})
    responses.add(responses.GET, f"{F5}/mgmt/tm/ltm/virtual", json={"items": []})
    res = build(source("lb", "f5-bigip", url=F5, username="u", password_env="F5P")).run()
    assert sum(a.kind == "certificate" for a in res.assets) == 3 and sum(a.kind == "key" for a in res.assets) == 2
    assert res.status == "partial" and "keys:listing" in res.coverage.gap_ids
    assert doctor.gap_fix("f5-bigip", "keys", "unavailable").action.startswith("the listing stopped part way")


def test_f5_helpers():
    assert fingerprint_sha256("SHA256/" + ":".join(["AB"] * 32)) == "ab" * 32
    assert fingerprint_sha256("SHA1/" + ":".join(["AB"] * 20)) is None
    assert fingerprint_sha256(None) is None
    assert common_name("emailAddress=x@y,CN=shop.example.com,OU=Web,O=Ex") == "shop.example.com"
    assert common_name("/C=US/O=Ex/CN=adc.example.com") == "adc.example.com"


# ======================================================================== NetScaler
def _ns_pair(certkey, cert, key_file="x.key", **kw):
    na = cert.not_valid_after_utc
    nb = cert.not_valid_before_utc
    row = {
        "certkey": certkey, "cert": f"/nsconfig/ssl/{certkey}.crt", "key": f"/nsconfig/ssl/{key_file}",
        "inform": "PEM", "signaturealg": "sha256WithRSAEncryption", "certificatetype": ["SRVR_CERT"],
        "serial": format(cert.serial_number, "X"), "issuer": cert.issuer.rfc4514_string(),
        "subject": cert.subject.rfc4514_string(),
        "clientcertnotbefore": nb.strftime("%b %e %H:%M:%S %Y GMT"),
        "clientcertnotafter": na.strftime("%b %e %H:%M:%S %Y GMT"),
        "daystoexpiration": 300, "publickey": "RSA", "publickeysize": 2048, "version": 3, "status": "Valid",
        "expirymonitor": "ENABLED",
    }  # fmt: skip
    row.update(kw)
    return {k: v for k, v in row.items() if v is not None}


def _ns_mock(monkeypatch, pairs, bindings=True, files=None, version=True):
    monkeypatch.setenv("NSP", "pw")
    if version:
        responses.add(responses.GET, f"{NS}/nitro/v1/config/nsversion", json=NS_VERSION)
    else:
        responses.add(responses.GET, f"{NS}/nitro/v1/config/nsversion", status=403,
                      json={"errorcode": 1044, "message": "Not authorized to execute this command"})  # fmt: skip
    responses.add(responses.GET, f"{NS}/nitro/v1/config/sslcertkey",
                  json={"errorcode": 0, "message": "Done", "severity": "NONE", "sslcertkey": pairs})  # fmt: skip
    if bindings:
        rows = [{"certkey": "shop", "servername": "vs-shop-ssl"}, {"certkey": "shop", "servername": "vs-shop-alt"},
                {"certkey": "pay-hsm", "servername": "vs-pay"}]  # fmt: skip
        responses.add(responses.GET, f"{NS}/nitro/v1/config/sslcertkey_sslvserver_binding",
                      json={"errorcode": 0, "sslcertkey_sslvserver_binding": rows})  # fmt: skip
    else:
        responses.add(responses.GET, f"{NS}/nitro/v1/config/sslcertkey_sslvserver_binding", status=403,
                      json={"errorcode": 1044, "message": "Not authorized to execute this command",
                            "severity": "ERROR"})  # fmt: skip
    for name, body in (files or {}).items():
        responses.add(responses.GET, re.compile(rf"{re.escape(NS)}/nitro/v1/config/systemfile\?args=filename:{name}.*"),
                      json=body[1], status=body[0])  # fmt: skip


@responses.activate
def test_netscaler_pairs_bindings_and_hsm_keys(monkeypatch):
    _, shop = make_cert("shop.example.com")
    _, root = make_cert("Corp Root", ca=True, days_valid=3650)
    _, old = make_cert("legacy.example.com", days_ago=400, days_valid=365)
    pairs = [
        _ns_pair("shop", shop, password=True),
        _ns_pair("pay-hsm", shop, key_file=None, hsmkey="luna-pay-01", publickey="ECDSA", publickeysize=256,
                 signaturealg="ecdsa-with-SHA384"),
        _ns_pair("corp-root", root, key_file=None, certificatetype=["ROOT_CERT"]),
        _ns_pair("legacy", old, signaturealg="sha1WithRSAEncryption", status="Expired"),
    ]  # fmt: skip
    del pairs[1]["key"], pairs[2]["key"]
    _ns_mock(monkeypatch, pairs)
    res = build(source("adc", "netscaler", url=NS, username="keycensus", password_env="NSP")).run()
    assert res.error is None and res.status == "complete", res.error
    by = {a.native_id: a for a in res.assets}
    assert set(by) == {"certkey:shop", "key:shop", "certkey:pay-hsm", "key:pay-hsm", "certkey:corp-root",
                       "certkey:legacy", "key:legacy"}  # fmt: skip
    c = by["certkey:shop"]
    assert c.name == "shop.example.com" and c.algorithm == "RSA" and c.key_size == 2048 and c.state == "active"
    assert c.expires.replace(microsecond=0) == shop.not_valid_after_utc.replace(microsecond=0)
    assert c.signature_hash == "SHA256" and c.fingerprint_sha256 is None
    assert {u["id"] for u in c.used_by} == {"vs-shop-ssl", "vs-shop-alt"}
    assert by["key:shop"].extra["encrypted"] and "in_clear" not in by["key:shop"].extra
    hsm = by["key:pay-hsm"]
    assert hsm.hardware_backed and hsm.exportable is False and hsm.location == "adc.example.com luna-pay-01"
    assert by["certkey:pay-hsm"].algorithm == "EC" and by["certkey:pay-hsm"].signature_hash == "SHA384"
    assert by["certkey:corp-root"].extra["is_ca"] and by["certkey:corp-root"].self_signed
    assert by["key:legacy"].extra["in_clear"] and by["certkey:legacy"].state == "deactivated"
    cpe = "cpe:2.3:a:citrix:netscaler_application_delivery_controller:14.1-29.72:*:*:*:*:*:*:*"
    assert all(a.extra["cpe"] == [cpe] for a in res.assets)
    assert all(c.request.headers["X-NITRO-USER"] == "keycensus" for c in responses.calls)
    assert all(c.request.method == "GET" for c in responses.calls)

    rules = {(f.asset_name, f.rule_id) for f in evaluate(res.assets, Policy.default())}
    assert ("legacy.example.com", "deprecated-signature-hash") in rules
    assert ("legacy.example.com", "cert-expired") in rules
    assert ("pay-hsm", "key-software-backed") not in rules and ("shop", "key-software-backed") in rules


@responses.activate
def test_netscaler_certificate_files_join_identities_and_find_a_copied_key(monkeypatch, tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    _, cert = make_cert("shop.example.com", key=key)
    der = cert.public_bytes(serialization.Encoding.DER)
    files = {"shop.crt": (200, {"systemfile": [{"filename": "shop.crt", "filelocation": "/nsconfig/ssl",
                                                "filecontent": base64.b64encode(pem(cert)).decode()}]}),
             "other.crt": (200, {"systemfile": [{"filecontent": base64.b64encode(der).decode()}]})}  # fmt: skip
    pairs = [_ns_pair("shop", cert, publickey="ECDSA", publickeysize=256),
             _ns_pair("other", cert, publickey="ECDSA", publickeysize=256)]  # fmt: skip
    _ns_mock(monkeypatch, pairs, files=files)
    res = build(source("adc", "netscaler", url=NS, username="u", password_env="NSP", read_certificates=True)).run()
    assert res.error is None, res.error
    c = next(a for a in res.assets if a.native_id == "certkey:shop")
    assert c.fingerprint_sha256 == hashlib.sha256(der).hexdigest() and c.curve == "P-256" and "sans" in c.extra
    q = next(cl.request.url for cl in responses.calls if "systemfile" in cl.request.url)
    assert "filelocation:%2Fnsconfig%2Fssl" in q

    # the same certificate and private key also on disk: one certificate identity, and the key is a copy
    (tmp_path / "shop.crt").write_bytes(pem(cert))
    (tmp_path / "shop.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))  # fmt: skip
    disk = build(source("web01", "files", paths=[str(tmp_path)])).run()
    assets = res.assets + disk.assets
    cert_ident = [i for i in identity.group(assets) if i.key == f"cert:{c.fingerprint_sha256}"]
    assert len(cert_ident) == 1 and cert_ident[0].places == 3  # two pairs on the ADC and the file
    copied = [f for f in evaluate(assets, Policy.default()) if f.rule_id == "private-key-copied"]
    assert {f.source for f in copied} == {"adc", "web01"} and len(copied) == 3


@responses.activate
def test_netscaler_read_only_policy_refusals_are_optional(monkeypatch):
    _, cert = make_cert("shop.example.com")
    files = {"shop.crt": (403, {"errorcode": 1044, "message": "Not authorized to execute this command"})}
    _ns_mock(monkeypatch, [_ns_pair("shop", cert)], bindings=False, files=files, version=False)
    res = build(source("adc", "netscaler", url=NS, username="u", password_env="NSP", read_certificates=True)).run()
    assert res.error is None and res.status == "complete"
    assert set(res.coverage.optional_denied) == {"sslcertkey_sslvserver_binding", "systemfile", "nsversion"}
    _, fix = doctor.optional_fix("netscaler", "systemfile")
    assert "show system file" in fix.action and fix.file == "deploy/netscaler/README.md"


def test_netscaler_helpers():
    assert nitro_time("Mar  1 00:00:00 2027 GMT").isoformat() == "2027-03-01T00:00:00+00:00"
    assert nitro_time("garbage") is None
    assert signature_hash("sha1WithRSAEncryption") == "SHA1"
    assert signature_hash("ecdsa-with-SHA384") == "SHA384"
    assert signature_hash("md5WithRSAEncryption") == "MD5" and signature_hash(None) is None


def test_offline_refuses_both():
    from keycensus.config import Config
    from keycensus.offline import problems

    cfg = Config(sources=[source("lb", "f5-bigip", url=F5), source("adc", "netscaler", url=NS)])
    assert len(problems(cfg)) == 2


@responses.activate
def test_load_balancer_assets_render_in_every_output(monkeypatch, cdx_validator, validator17):  # noqa: F811
    from keycensus.exporters import cbom, csv_export, html_report, json_export, sarif
    from keycensus.model import Inventory, utcnow

    _, cert = make_cert("shop.example.com")
    _f5_mock(monkeypatch, cert)
    _ns_mock(monkeypatch, [_ns_pair("shop", cert)])
    f5 = build(source("lb", "f5-bigip", url=F5, username="u", password_env="F5P")).run()
    ns = build(source("adc", "netscaler", url=NS, username="u", password_env="NSP")).run()
    inv = Inventory(generated_at=utcnow(), sources=[f5, ns])
    inv.findings = evaluate(inv.assets, Policy.default())
    bom = json.loads(cbom.render(inv, "1.6"))
    cdx_validator.validate(bom)
    validator17.validate(json.loads(cbom.render(inv, "1.7")))
    props = [p for c in bom["components"] for p in c.get("properties", [])]
    assert any(p["name"] == "keycensus:usedBy:virtual-server" and "/Common/vs_shop" in p["value"] for p in props)
    assert any(p["name"] == "keycensus:platformCpe" and "big-ip" in p["value"] for p in props)
    assert "vs-shop-ssl" in html_report.render(inv) and "vs-shop-ssl" in csv_export.render(inv)
    json.loads(json_export.render(inv))
    json.loads(sarif.render(inv))
