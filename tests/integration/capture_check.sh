#!/bin/sh
# Passive discovery, run by CI: real traffic recorded with tcpdump on the loopback interface, then read three
# ways by the `capture` source: the pcap itself, and the logs Zeek writes from it in TSV and in JSON. This is
# NCCoE SP 1800-38B (preliminary draft) tests C.1 and C.2 in small: discovery from recorded traffic, checked
# against what the servers were configured to do.
#
# The traffic: OpenSSL servers with TLS 1.3, with TLS 1.2 only (so the certificate is in the clear), and with
# TLS 1.0 and a non-forward-secret cipher if this OpenSSL still allows it; OpenSSH answering ssh-keyscan; and
# an HTTP/3 (QUIC) handshake from aioquic.
#
# Needs: keycensus and aioquic installed, openssl, ssh-keygen, ssh-keyscan, sshd, tcpdump, docker, and sudo
# (for tcpdump and sshd).
set -eu

REPO=$(cd "$(dirname "$0")/../.." && pwd)
ZEEK=${ZEEK_IMAGE:-zeek/zeek:9.0.2}
W=$(mktemp -d)
cd "$W"
mkdir zeek-tsv zeek-json

openssl req -x509 -newkey rsa:2048 -nodes -keyout tls.key -out tls.crt -subj /CN=capture.test -days 30 2>/dev/null
ssh-keygen -q -t ed25519 -N "" -f ssh_host_ed25519_key
cat > sshd_config <<EOF
Port 2222
ListenAddress 127.0.0.1
HostKey $W/ssh_host_ed25519_key
PidFile $W/sshd.pid
UsePAM no
EOF

sudo tcpdump -i lo -U -s 0 -w real.pcap 'tcp port 4433 or tcp port 4434 or tcp port 4435 or tcp port 2222 or udp port 4443' \
  2> tcpdump.log &
sleep 2

sudo mkdir -p /run/sshd
sudo /usr/sbin/sshd -f "$W/sshd_config"
openssl s_server -accept 4433 -cert tls.crt -key tls.key -www -quiet > /dev/null 2>&1 &
S1=$!
openssl s_server -accept 4434 -cert tls.crt -key tls.key -no_tls1_3 -cipher ECDHE-RSA-AES128-GCM-SHA256 -www -quiet \
  > /dev/null 2>&1 &
S2=$!
openssl s_server -accept 4435 -cert tls.crt -key tls.key -tls1 -cipher 'AES128-SHA:@SECLEVEL=0' -www -quiet \
  > /dev/null 2>&1 &
S3=$!
sleep 1

echo | timeout 10 openssl s_client -connect 127.0.0.1:4433 -servername capture.test > /dev/null 2>&1
echo | timeout 10 openssl s_client -connect 127.0.0.1:4433 -groups secp384r1 > /dev/null 2>&1
echo | timeout 10 openssl s_client -connect 127.0.0.1:4434 > /dev/null 2>&1
if echo | timeout 10 openssl s_client -connect 127.0.0.1:4435 -tls1 -cipher 'AES128-SHA:@SECLEVEL=0' > /dev/null 2>&1; then
  touch legacy-ok
fi
timeout 10 ssh-keyscan -p 2222 127.0.0.1 > /dev/null 2>&1
timeout 30 python3 - <<'EOF'
import asyncio, ssl
from aioquic.asyncio import connect, serve
from aioquic.quic.configuration import QuicConfiguration

async def main():
    sc = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    sc.load_cert_chain("tls.crt", "tls.key")
    server = await serve("127.0.0.1", 4443, configuration=sc)
    cc = QuicConfiguration(is_client=True, alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE, server_name="h3.capture.test")
    async with connect("127.0.0.1", 4443, configuration=cc) as c:
        await c.ping()
    server.close()

asyncio.run(main())
EOF
sleep 2

sudo pkill -INT -x tcpdump || true
kill "$S1" "$S2" "$S3" 2> /dev/null || true
sudo kill "$(cat sshd.pid)" 2> /dev/null || true
sleep 1
sudo chown "$(id -u)" real.pcap
cat tcpdump.log

# Zeek reads the same capture; -C because loopback packets carry unfinished checksums
[ -n "${KEYCENSUS_SKIP_ZEEK:-}" ] || docker run --rm -v "$W:/w" -w /w/zeek-tsv "$ZEEK" zeek -C -r /w/real.pcap
[ -n "${KEYCENSUS_SKIP_ZEEK:-}" ] || docker run --rm -v "$W:/w" -w /w/zeek-json "$ZEEK" zeek -C -r /w/real.pcap LogAscii::use_json=T
ls -l zeek-tsv zeek-json

python3 "$REPO/tests/integration/capture_check.py" "$W"
