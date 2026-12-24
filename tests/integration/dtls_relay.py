"""A UDP relay that gives each DTLS client its own `openssl s_server`.

`openssl s_server` handles one DTLS client at a time and answers whichever address wrote to it last, so a
second probe would get the first one's handshake. Real servers keep each client apart; this relay does the
same for the tests: each new client address gets a fresh `s_server -naccept 1` on a port of its own, and
datagrams are passed both ways. With `record`, every datagram is kept, grouped into rounds (what the client
sent, then what the server answered), which is how tests/fixtures/dtls was made.
"""

from __future__ import annotations

import socket
import subprocess
import threading
import time
from pathlib import Path


def _free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class DtlsRelay:
    def __init__(self, openssl: str, cert: Path, key: Path, args: list[str], record: bool = False):
        self.openssl, self.cert, self.key, self.args = openssl, cert, key, args
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.backends: dict[tuple, tuple[socket.socket, subprocess.Popen]] = {}
        self.rounds: dict[tuple, list[dict[str, list[str]]]] = {}
        self.record = record
        self.lock = threading.Lock()
        self.closed = False
        threading.Thread(target=self._from_clients, daemon=True).start()

    def _backend(self, client: tuple) -> socket.socket:
        port = _free_udp_port()
        proc = subprocess.Popen([self.openssl, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", str(self.cert),
                                 "-key", str(self.key), "-naccept", "1", "-quiet", *self.args],
                                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)  # fmt: skip
        time.sleep(0.6)  # s_server binds before it reads; there is nothing to wait on
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.connect(("127.0.0.1", port))
        self.backends[client] = (up, proc)
        threading.Thread(target=self._from_server, args=(client, up), daemon=True).start()
        return up

    def _note(self, client: tuple, side: str, data: bytes) -> None:
        if not self.record:
            return
        with self.lock:
            rounds = self.rounds.setdefault(client, [])
            if side == "client" and (not rounds or rounds[-1]["server"]):
                rounds.append({"client": [], "server": []})
            if rounds:
                rounds[-1][side].append(data.hex())

    def _from_clients(self) -> None:
        while not self.closed:
            try:
                data, client = self.sock.recvfrom(65535)
            except OSError:
                return
            up = self.backends[client][0] if client in self.backends else self._backend(client)
            self._note(client, "client", data)
            try:
                up.send(data)
            except OSError:
                pass

    def _from_server(self, client: tuple, up: socket.socket) -> None:
        while not self.closed:
            try:
                data = up.recv(65535)
            except OSError:
                return
            self._note(client, "server", data)
            try:
                self.sock.sendto(data, client)
            except OSError:
                return

    def close(self) -> None:
        self.closed = True
        self.sock.close()
        for up, proc in self.backends.values():
            up.close()
            proc.kill()
            proc.wait()
