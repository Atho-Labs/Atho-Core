#!/usr/bin/env python3
"""Disposable regnet process checks; never opens an existing chain or wallet."""
import contextlib
import http.client
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def node(binary, trust, rpm=180):
    with tempfile.TemporaryDirectory(prefix="atho-mobile-api-regnet-") as folder:
        port = unused_port()
        env = {k: v for k, v in os.environ.items() if not k.startswith("ATHO_")}
        env.update({
            "ATHO_API_ENABLED": "true", "ATHO_API_BIND": "127.0.0.1",
            "ATHO_API_PORT": str(port), "ATHO_API_PUBLIC_READ_ONLY": "true",
            "ATHO_API_ADMIN_ENABLED": "false", "ATHO_API_WALLET_ENABLED": "false",
            "ATHO_API_MINING_ENABLED": "false", "ATHO_API_RATE_LIMIT_ENABLED": "true",
            "ATHO_API_RATE_LIMIT_RPM": str(rpm),
            "ATHO_API_HEAVY_RATE_LIMIT_RPM": "90",
            "ATHO_API_TRUST_LOOPBACK_PROXY": str(trust).lower(),
        })
        with open(Path(folder) / "process.log", "w+") as log:
            process = subprocess.Popen([
                str(binary), "--network", "regnet", "--data-dir", folder,
                "--p2p-addr", "127.0.0.1:0", "--rpc-addr", "127.0.0.1:0",
                "--advertise-mode", "off", "--peer-only",
            ], env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                for _ in range(200):
                    if process.poll() is not None:
                        log.seek(0)
                        raise RuntimeError("Disposable node failed: " + log.read()[-2000:])
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=.2):
                            break
                    except OSError:
                        time.sleep(.1)
                else:
                    raise RuntimeError("Disposable API startup timeout")
                yield port
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def request(port, path="health", headers=(), body=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    encoded = None if body is None else json.dumps(body).encode()
    connection.putrequest("GET" if body is None else "POST", "/api/v1/" + path)
    for key, value in headers:
        connection.putheader(key, value)
    if encoded is not None:
        connection.putheader("Content-Type", "application/json")
        connection.putheader("Content-Length", str(len(encoded)))
    connection.endheaders(encoded)
    response = connection.getresponse()
    status, data = response.status, json.loads(response.read())
    connection.close()
    return status, data


def main():
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else "target/release/athod").resolve()
    a, b = [("X-Forwarded-For", "198.51.100.8")], [("X-Forwarded-For", "198.51.100.9")]
    with node(binary, True, rpm=3) as port:
        for _ in range(3):
            assert request(port, headers=a)[0] == 200
        assert request(port, headers=a)[0] == 429
        assert request(port, headers=b)[0] == 200
        # Invalid chains, duplicate headers and hostnames all fall back to
        # the SAME socket identity; they cannot mint new limiter buckets.
        for headers in [a + b, [("X-Forwarded-For", "a.example")],
                        [("X-Forwarded-For", "198.51.100.8, 198.51.100.9")]]:
            assert request(port, headers=headers)[0] == 200
        assert request(port, headers=a + b)[0] == 429
    with node(binary, False, rpm=3) as port:
        for headers in [a, b, a]:
            assert request(port, headers=headers)[0] == 200
        assert request(port, headers=b)[0] == 429
    with node(binary, False) as port:
        alphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz"
        def fixed(data, width):
            value, digits = int.from_bytes(data, "big"), ""
            while value:
                value, digit = divmod(value, len(alphabet))
                digits = alphabet[digit] + digits
            return (digits or alphabet[0]).rjust(width, alphabet[0])
        addresses = []
        for i in range(256):
            body = fixed(bytes([1]) + bytes([i]) * 32, 46)
            checksum = hashlib.sha3_256(("R" + body).encode()).digest()[:4]
            addresses.append("R" + body + fixed(checksum, 6))
        status, limits = request(port, "limits")
        assert status == 200 and limits["data"]["max_wallet_query_addresses"] == 256
        status, scan = request(port, "wallet/utxos/query", body={
            "addresses": addresses, "address_limit": 256, "result_limit": 256})
        assert status == 200 and len(scan["data"]["addresses"]) == 256
        assert scan["data"]["counts"]["owned_unspent_outputs"] == 0
        assert request(port, "wallet/utxos/query", body={"addresses": addresses + ["invalid"]})[0] == 400
        assert request(port, "wallet/utxos/query", body={"addresses": addresses[:1] * 2})[0] == 400
        status, block = request(port, "block/height/0?limit=1")
        assert status == 200
        txid = block["data"]["coinbase_txid"]
        status, legacy = request(port, "tx/proofs/batch", body={"txids": [txid]})
        assert status == 200 and "raw_transaction_hex" not in legacy["data"]["results"][0]["proof"]
        status, raw = request(port, "tx/proofs/batch", body={"txids": [txid], "include_transaction": True})
        assert status == 200
        status, single = request(port, f"tx/{txid}/proof")
        assert status == 200
        assert raw["data"]["results"][0]["proof"] == single["data"]
        assert request(port, "tx/proofs/batch", body={"txids": [txid], "include_transaction": "true"})[0] == 400
        assert request(port, "tx/proofs/batch", body={"txids": [txid, txid], "include_transaction": True})[0] == 400
        assert request(port, "tx/proofs/batch", body={"txids": [txid] * 65, "include_transaction": True})[0] == 400
    print("PASS: proxy identity isolation, canonical raw proof parity, 256-address scans and oversized/duplicate batch rejection")


if __name__ == "__main__":
    main()
