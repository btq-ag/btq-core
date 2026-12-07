#!/usr/bin/env python3
# Copyright (c) 2026 The BTQ Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Run the BTQ Core #354 wallet derivation known-answer test on isolated regtest."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
import time

# Public test-only fixture. Never fund any addresses derived from it.
# The expected fingerprints were computed independently of the wallet path.
PRIVATE_DESCRIPTOR = (
    "pkh(tprv8ZgxMBicQKsPcsbL9DeQ3zWViW4rT5xsxYNbWcnE56ZqZdagb8uMLc1aL1ZVQ91SstpV9jY"
    "VBKDDroVj38EQkE5uydxccBdY6AWWmLZ6NkR/*)#v6lvxqek"
)
PUBLIC_DESCRIPTOR = (
    "pkh(tpubD6NzVbkrYhZ4WLd82sJzTQAcHXancR9nXqyNo8pXVNNEQ7qTDXiwX6dSW9S"
    "19C1Z38K3Shs2yGiLvbAY7RKwYXhnMCU9o1kAx7HYkpngeEc/*)#3y6yffy4"
)
EXPECTED = (
    "379c5fab691c8559d598b791bba8fc5667a03bd0af7549a7b3beffe23878c14d",
    "c97097b82de4d8d3fe347b4f4bb18ca587287563a2c55fbff7d2f65286c1a7d8",
)


def require(condition, problem):
    if not condition:
        raise AssertionError(problem)


def run_test(bindir, datadir):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    options = ["-regtest", f"-datadir={datadir}", f"-rpcport={port}"]
    with (datadir / "console.log").open("w") as console:
        node = subprocess.Popen(
            [
                str(bindir / "btqd"), *options, "-server=1", "-listen=0",
                "-connect=0", "-discover=0", "-dnsseed=0", "-rpcbind=127.0.0.1",
            ],
            stdout=console,
            stderr=subprocess.STDOUT,
        )

    def rpc(*args):
        raw = subprocess.check_output(
            [str(bindir / "btq-cli"), *options, *args], stderr=subprocess.PIPE, text=True, timeout=10,
        )
        if raw.strip():
            return json.loads(raw)

    try:
        for _ in range(100):
            if node.poll() is not None:
                raise RuntimeError(f"btqd stopped. See {datadir / 'console.log'}")
            try:
                version = rpc("getnetworkinfo")["subversion"]
                break
            except subprocess.CalledProcessError:
                time.sleep(0.1)
        else:
            raise RuntimeError("Timed out waiting for regtest RPC")

        require(rpc("getblockchaininfo")["chain"] in ("regtest", "btqregtest"), "expected regtest")
        print(f"Wallet RPC version {version}")
        rpc("-named", "createwallet", "wallet_name=fixture", "blank=true", "descriptors=true")
        wallet = "-rpcwallet=fixture"
        require(rpc(wallet, "getwalletinfo")["descriptors"], "expected descriptor wallet")

        normal_form = rpc("getdescriptorinfo", PRIVATE_DESCRIPTOR)["descriptor"]
        require(normal_form == PUBLIC_DESCRIPTOR, "public descriptor fixture mismatch")

        import_result = rpc(
            wallet, "importdescriptors",
            json.dumps([{"desc": PRIVATE_DESCRIPTOR, "active": True, "range": [0, 20], "timestamp": "now"}]),
        )
        require(import_result[0]["success"], f"descriptor import failed: {import_result}")

        fingerprints = []
        for index, expected in enumerate(EXPECTED):
            address = rpc(wallet, "getnewdilithiumaddress")
            response = rpc(wallet, "getdilithiumpubkey", address["p2mr_id"])
            require(response["address"] == address["address"], "wallet returned a different address")
            require(len(response["pubkeys"]) == 1, "expected a single-key P2MR address")
            key = response["pubkeys"][0]
            require(key["ismine"], "wallet must own the fixture output")
            public_key = bytes.fromhex(key["pubkey"])
            require(len(public_key) == 2592, f"index {index}: expected a 2592-byte ML-DSA-87 public key")
            fingerprint = sha256(public_key).hexdigest()
            require(fingerprint == expected, f"index {index}: fingerprint {fingerprint} != {expected}")
            fingerprints.append(fingerprint)
            print(f"PASS index {index}: {len(public_key)}-byte public key SHA-256 {fingerprint}")
        require(fingerprints[0] != fingerprints[1], "changing index must change the public key")
        print("PASS negative control: changing the index changes the key")
    finally:
        node.terminate()
        try:
            node.wait(timeout=10)
        except subprocess.TimeoutExpired:
            node.kill()
            node.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bindir", type=Path, help="directory containing the BTQ Core v0.6.0 btqd and btq-cli")
    arguments = parser.parse_args()
    with TemporaryDirectory(prefix="btq-354-regtest-") as temp_dir:
        data = Path(temp_dir)
        try:
            run_test(arguments.bindir.resolve(), data)
        except Exception:
            log = data / "console.log"
            if log.exists():
                print(log.read_text(errors="replace")[-4000:])
            raise
