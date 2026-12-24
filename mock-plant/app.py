"""A pretend plant controller for the demo: an OPC UA server (asyncua) with the kind of endpoint
list KeyCensus finds on real plant floors. Next to a secure Basic256Sha256 endpoint it still offers
no security at all (for an old HMI), the deprecated Basic256 policy, and user-name sign-in on the
unprotected endpoint, so the demo shows all three OPC UA findings. It publishes a few process values
that change, like a filling line would. Nothing here is a real plant."""

import asyncio
import math
import os
import time
from pathlib import Path

from asyncua import Server, ua
from asyncua.crypto.cert_gen import setup_self_signed_certificate
from asyncua.server.user_managers import UserManager
from cryptography.x509.oid import ExtendedKeyUsageOID

PORT = int(os.environ.get("OPCUA_PORT", "4840"))
HOST = os.environ.get("OPCUA_HOST", "plant")


class DemoUsers(UserManager):
    """Accepts operator/operator: the point is that the server takes passwords on an endpoint with no security."""

    def get_user(self, iserver, username=None, password=None, certificate=None):
        return username == "operator" and password == "operator"


async def main() -> None:
    server = Server(user_manager=DemoUsers())
    await server.init()
    server.set_endpoint(f"opc.tcp://0.0.0.0:{PORT}/line1")
    server.set_server_name("Filling line 1 controller (demo)")
    await server.set_application_uri("urn:demo:plant:line1")
    server.set_security_policy([
        ua.SecurityPolicyType.NoSecurity,
        ua.SecurityPolicyType.Basic256_SignAndEncrypt,
        ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt,
    ])  # fmt: skip
    server.set_security_IDs(["Anonymous", "Username"])
    certs = Path("/tmp/opcua")
    certs.mkdir(exist_ok=True)
    key, cert = certs / "key.pem", certs / "cert.der"
    await setup_self_signed_certificate(key, cert, "urn:demo:plant:line1", HOST, [ExtendedKeyUsageOID.SERVER_AUTH],
                                        {"organizationName": "Demo Bottling Co"})  # fmt: skip
    await server.load_certificate(str(cert))
    await server.load_private_key(str(key))

    ns = await server.register_namespace("urn:demo:plant")
    line = await server.nodes.objects.add_object(ns, "FillingLine1")
    temp = await line.add_variable(ns, "TankTemperature", 21.0)
    count = await line.add_variable(ns, "BottlesFilled", 0)
    async with server:
        print(f"OPC UA server on opc.tcp://{HOST}:{PORT}/line1", flush=True)
        n = 0
        while True:
            n += 1
            await temp.write_value(21.0 + math.sin(time.time() / 30))
            await count.write_value(n)
            await asyncio.sleep(1)


if __name__ == "__main__":
    asyncio.run(main())
