#!/usr/bin/env python3
"""Local multi-node regnet stress campaign with deliberate breakage.

Runs N athod nodes on 127.0.0.1 (regnet only, never a public network), two of
them with CPU miners, and puts the network through a sequence of breaks:

  1. baseline       - mine, then require every node on the same tip
  2. crash-loop     - SIGKILL a non-mining node repeatedly while miners run
  3. partition      - split into two mining halves, let both chains grow,
                      heal, and require convergence on one tip (a reorg)
  4. torn-write     - SIGKILL a node, append garbage to its newest block file
                      (trailing garbage, not a half-written record), restart,
                      and require it to stay up and catch up
  5. miner-crash    - SIGKILL the node a miner is attached to mid-template
  7. freeze         - SIGSTOP a node for 30 s while others mine, then SIGCONT
  8. junk-flood     - garbage, short-write and slow-drip connections at one
                      node's P2P port, all before the encrypted handshake
  10. truncated tail - SIGKILL a node, cut its newest block file in the middle
                      of the last record (a torn write that lost bytes the
                      database already points at), restart, require catch-up
  11. post-handshake - run the atho-net-attack battery (hostile messages sent
                      inside an authenticated, encrypted session) at one node
  12. transactions   - fund a throwaway wallet from matured coinbases, send
                      transactions through one node, require relay to every
                      mempool, a rejected conflicting spend, and confirmation
  13. double-spend   - partition; spend the same coin differently on each
      across a split   side and mine both; heal; the longer side's spend must
                      win everywhere, the loser must vanish, and a
                      non-conflicting transaction from the losing side must
                      return to the mempool and confirm again
  14. cross-node     - ask every node the same read-only RPC and HTTP API
      answers          questions; answers must be identical apart from fields
                      that describe a node's own history
  15. mempool        - split coins until the wallet holds over 1,000, restart
      pressure         every node with the mempool limited to 1,000
                      transactions (the lowest the node accepts), fill it,
                      then require a cheaper transaction to be refused and
                      dearer ones to push out exactly the cheapest
  16. chaos          - for a fixed time, random overlapping faults with no
                      settling in between: kills, damaged block files,
                      freezes, junk bursts, hard partitions, and kills a
                      moment into the reorg, while two miners and a
                      transaction sender keep running
  6. verify         - run last: restart all nodes, `verifychain 3 0` on each
                      (full replay from genesis against the live UTXO set),
                      identical `gettxoutsetinfo` on all, supply == height x
                      subsidy (fees move coins to the miner, so this holds
                      with transactions too)

After every phase all nodes must agree on height and best hash within a
deadline. Any node process that exits without the harness killing it is a
failure, and every node log is scanned for panics at the end. Phase numbers match the labels in the results table. Results are
appended to a Markdown report.

Usage:
  python3 scripts/regnet_stress.py --bin-dir target/release --work-dir /tmp/stress \
      --report /tmp/atho-regnet-results.md [--nodes 4] [--quick]
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import signal
import socket
import threading
import urllib.error
import urllib.request
import subprocess
import sys
import time
from pathlib import Path

P2P_BASE = 19300
RPC_BASE = 19400
# Loopback HTTP API, one port per node (used by the cross-node comparison).
API_BASE = 19450
# First port offset used for partitioned halves (P2P_BASE + offset + index).
PARTITION_OFFSET = 200
# Throwaway regnet addresses (atho-address generate regnet, fixed test seed).
# Distinct payout per miner makes competing blocks differ; with one shared
# address, partitioned miners produce byte-identical blocks and never fork.
# Node 0's entry is replaced at start-up by the stress wallet's address, so
# the transaction phases have matured coinbases to spend.
REWARD_ADDRESSES = [
    "R29kkcd4pEgpNKGU7yH7edVQRUpPHtC8QUDXSZMWQrAUk5G9u8t76",
    "R29TKHE24mCC2cfS6WgQnng4FBJRcxj7e6jKAvTNxJFF9ua3JehBs",
    "R2F2kRjQngZYDWqmgdxKr2EgypcpZYCN9TeCzpAbp4bumXx8RbN23",
    "R29ra6Wd8tT3uc5fe6vyKZfAbBfvXNAjMEFnffMG4Rjy7Fw5cc3CY",
]
SUBSIDY_ATOMS = 800_000_000
COINBASE_MATURITY = 200
# Password for the throwaway regnet wallet. It only ever holds regnet coins.
WALLET_PASSWORD = "regnet-stress-throwaway"


class Wallet:
    """Throwaway regnet wallet driven through the atho-wallet CLI."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.path = Path(args.work_dir) / "stress.wallet"
        self.env = dict(os.environ)
        # Keep every wallet side file inside the work directory.
        self.env["ATHO_DATA_DIR"] = str(Path(args.work_dir) / "walletdata")
        self.env["STRESS_WALLET_PW"] = WALLET_PASSWORD

    def run(self, *command: str, wallet: Path | None = None) -> tuple[int, str, str]:
        cmd = [
            str(Path(self.args.bin_dir) / "atho-wallet"), command[0],
            *(["regnet"] if command[0] == "create" else ["--wallet", str(wallet or self.path)]),
            *command[1:], "--wallet-password-env", "STRESS_WALLET_PW",
        ]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, env=self.env, timeout=180)
        except subprocess.TimeoutExpired:
            return 1, "", "timeout"
        return out.returncode, out.stdout, out.stderr

    def create(self) -> str:
        """Create the wallet, or reuse the one already in the work directory."""
        address_file = self.path.with_suffix(".address")
        if self.path.exists() and address_file.exists():
            return address_file.read_text().strip()
        code, out, err = self.run("create", "--out", str(self.path))
        match = re.search(r"^preview_receive_address=(\S+)$", out, re.M)
        if code != 0 or not match:
            raise RuntimeError(f"wallet create failed: {err.strip()[:200]}")
        address_file.write_text(match.group(1) + "\n")
        return match.group(1)

    def copy(self, name: str) -> Path:
        target = Path(self.args.work_dir) / name
        shutil.copy(self.path, target)
        return target

    def spendable(self, node: "Node") -> list[str]:
        """Outpoints (txid:vout) the wallet can spend now, as seen by `node`."""
        code, out, _ = self.run("list-utxos", "--network", "regnet", "--rpc-url", f"127.0.0.1:{node.rpc}")
        if code != 0:
            return []
        coins = []
        for block in re.split(r"\nutxo\[\d+\]\n", out)[1:]:
            fields = dict(line.strip().split("=", 1) for line in block.splitlines() if "=" in line)
            if fields.get("spendable") == "true":
                coins.append(f"{fields['txid']}:{fields['vout']}")
        return coins

    def send(self, node: "Node", address: str, amount: str, coin: str,
             dry_run: bool = False, wallet: Path | None = None,
             fee_rate: int | None = None) -> tuple[str | None, str | None, str]:
        """Spend `coin`. Returns (txid, raw hex, error text)."""
        code, out, err = self.run(
            "send", "--network", "regnet", "--rpc-url", f"127.0.0.1:{node.rpc}",
            "--address", address, "--amount", amount, "--input", coin,
            *(["--fee-rate", str(fee_rate)] if fee_rate is not None else []),
            *(["--dry-run"] if dry_run else []), wallet=wallet,
        )
        txid = re.search(r"^submitted_txid=(\w+)$", out, re.M)
        raw = re.search(r"^raw_tx_hex=(\w+)$", out, re.M)
        return (txid.group(1) if txid else None, raw.group(1) if raw else None,
                "" if code == 0 else err.strip()[-200:])


class Node:
    def __init__(self, index: int, args: argparse.Namespace) -> None:
        self.index = index
        self.args = args
        self.data_dir = Path(args.work_dir) / f"node{index}"
        self.p2p = P2P_BASE + index
        self.rpc = RPC_BASE + index
        self.api = API_BASE + index
        # Extra environment for the next start (phase 15 sets a mempool limit).
        self.extra_env: dict[str, str] = {}
        self.proc: subprocess.Popen | None = None
        self.peers: list[int] = []
        # Port offset lets a phase move nodes to fresh ports so that peer
        # addresses remembered from earlier phases cannot bridge a partition.
        self.port_offset = 0
        self.log_path = Path(args.work_dir) / f"node{index}.log"
        self.log = open(self.log_path, "ab")
        # Exit codes of processes that died without the harness killing them.
        self.unexpected_exits: list[int] = []

    def check_exit(self) -> None:
        """Record the process if it exited on its own since it was started."""
        if self.proc is not None and self.proc.poll() is not None:
            self.unexpected_exits.append(self.proc.returncode)
            self.proc = None

    def start(self, peers: list[int] | None = None, port_offset: int | None = None) -> None:
        self.check_exit()
        if self.alive():
            raise RuntimeError(f"node{self.index} already running")
        if peers is not None:
            self.peers = peers
        if port_offset is not None:
            self.port_offset = port_offset
        cmd = [
            str(Path(self.args.bin_dir) / "athod"),
            "--network", "regnet",
            "--data-dir", str(self.data_dir),
            "--rpc-addr", f"127.0.0.1:{self.rpc}",
            "--p2p-addr", f"127.0.0.1:{self.p2p + self.port_offset}",
            "--advertise-mode", "off",
            "--peer-only",
        ]
        for peer in self.peers:
            cmd += ["--peer", f"127.0.0.1:{P2P_BASE + peer + self.port_offset}"]
        env = dict(os.environ)
        env["ATHO_DATA_DIR"] = str(self.data_dir)
        env["ATHO_API_ENABLED"] = "1"
        env["ATHO_API_PORT"] = str(self.api)
        env.update(self.extra_env)
        self.proc = subprocess.Popen(cmd, stdout=self.log, stderr=self.log, env=env)

    def kill(self, sig: int = signal.SIGKILL) -> None:
        self.check_exit()
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(sig)
            try:
                self.proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.proc = None

    def stop(self) -> None:
        self.check_exit()
        if self.proc and self.proc.poll() is None:
            self.rpc_call("--confirm", "stop")
            try:
                self.proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                self.kill(signal.SIGTERM)
        self.proc = None

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def rpc_full(self, *command: str) -> tuple[int, str, str]:
        """Like rpc_call, but keeps the exit code and the error text."""
        cmd = [
            str(Path(self.args.bin_dir) / "atho-cli"),
            "--network", "regnet",
            "--rpc-url", f"127.0.0.1:{self.rpc}",
            "--format", "json",
            *command,
        ]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        except subprocess.TimeoutExpired:
            return 1, "", "timeout"
        return out.returncode, out.stdout.strip(), out.stderr.strip()

    def api_get(self, route: str) -> str:
        """GET a loopback HTTP API route; returns the body or 'HTTP <status>'."""
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.api}{route}", timeout=20) as reply:
                return reply.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as err:
            return f"HTTP {err.code} {err.read().decode('utf-8', 'replace')[:200]}"
        except (OSError, ValueError) as err:
            return f"unreachable: {err}"

    def tx_source(self, txid: str) -> str | None:
        """'chain', 'mempool', or None when the node does not know the tx."""
        raw = self.rpc_call("getrawtransaction", txid)
        try:
            return json.loads(raw).get("source") if raw else None
        except json.JSONDecodeError:
            return None

    def mempool(self) -> set[str] | None:
        raw = self.rpc_call("getrawmempool")
        try:
            return set(json.loads(raw)) if raw is not None else None
        except (json.JSONDecodeError, TypeError):
            return None

    def rpc_call(self, *command: str) -> str | None:
        cmd = [
            str(Path(self.args.bin_dir) / "atho-cli"),
            "--network", "regnet",
            "--rpc-url", f"127.0.0.1:{self.rpc}",
            "--format", "json",
            *command,
        ]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        except subprocess.TimeoutExpired:
            return None
        return out.stdout.strip() if out.returncode == 0 else None

    def tip(self) -> tuple[int, str] | None:
        count = self.rpc_call("getblockcount")
        best = self.rpc_call("getbestblockhash")
        if count is None or best is None:
            return None
        return int(_scalar(count)), str(_scalar(best))

    def chainwork(self) -> int | None:
        raw = self.rpc_call("getblockchaininfo")
        try:
            info = json.loads(raw) if raw is not None else None
            value = info.get("chainwork") if isinstance(info, dict) else None
            if not isinstance(value, str):
                return None
            work = int(value, 16)
            return work if work >= 0 else None
        except (json.JSONDecodeError, ValueError):
            return None


class Miner:
    def __init__(self, node: Node, args: argparse.Namespace, reward_address: str) -> None:
        self.node = node
        self.args = args
        self.reward_address = reward_address
        self.proc: subprocess.Popen | None = None
        self.log = open(Path(args.work_dir) / f"miner{node.index}.log", "ab")

    def start(self) -> None:
        cmd = [
            str(Path(self.args.bin_dir) / "atho-mine"),
            "--network", "regnet",
            "--rpc-addr", f"127.0.0.1:{self.node.rpc}",
            "--cores", "1",
            "--backend", "cpu",
            "--loop",
            "--retry-delay", "1",
            "--max-consecutive-errors", "1000000",
            "--reward-address", self.reward_address,
        ]
        self.proc = subprocess.Popen(cmd, stdout=self.log, stderr=self.log)

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.proc = None


def _scalar(raw: str):
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return raw.strip().strip('"')
    if isinstance(value, dict):
        for key in ("result", "data", "value", "height", "hash", "blocks"):
            if key in value:
                inner = value[key]
                return inner if not isinstance(inner, dict) else next(iter(inner.values()))
        return next(iter(value.values()))
    return value


def tied_heaviest_tip(views: list[tuple[int, tuple[int, str] | None, int | None]]) -> tuple[int, int] | None:
    """Choose a lab miner only for distinct tips tied at greatest verified work.

    Height is not a work proxy. A lower-work tie must not distract the harness
    from testing propagation of a uniquely heavier branch.
    """
    if not views or any(tip is None or work is None for _, tip, work in views):
        return None
    maximum = max(work for _, _, work in views)
    heaviest = [(index, tip) for index, tip, work in views if work == maximum]
    if len({tip[1] for _, tip in heaviest}) < 2:
        return None
    return min(index for index, _ in heaviest), maximum


class Campaign:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        Path(args.work_dir).mkdir(parents=True, exist_ok=True)
        self.nodes = [Node(i, args) for i in range(args.nodes)]
        self.miners: dict[int, Miner] = {}
        self.results: list[tuple[str, bool, str]] = []
        self.rng = random.Random(args.seed)
        self.wallet = Wallet(args)
        self.reward_addresses = list(REWARD_ADDRESSES)
        # Node 0 mines to the wallet from block 1, so its early coinbases are
        # mature by the time the transaction phases run.
        self.reward_addresses[0] = self.wallet.create()

    # -- helpers ---------------------------------------------------------
    def full_mesh(self, index: int) -> list[int]:
        return [i for i in range(len(self.nodes)) if i != index]

    def start_all(self) -> None:
        for node in self.nodes:
            node.start(self.full_mesh(node.index), port_offset=0)
        self.wait_rpc(self.nodes)

    def wait_rpc(self, nodes: list[Node], deadline: float = 90) -> None:
        end = time.time() + deadline
        pending = list(nodes)
        while pending and time.time() < end:
            pending = [n for n in pending if n.tip() is None]
            time.sleep(1)
        if pending:
            raise RuntimeError(f"RPC never came up on nodes {[n.index for n in pending]}")

    def start_miner(self, index: int) -> None:
        miner = Miner(self.nodes[index], self.args, self.reward_addresses[index])
        miner.start()
        self.miners[index] = miner

    def stop_miner(self, index: int) -> None:
        miner = self.miners.pop(index, None)
        if miner:
            miner.stop()

    def wait_for(self, check, deadline: float, interval: float = 2) -> bool:
        end = time.time() + deadline
        while time.time() < end:
            if check():
                return True
            time.sleep(interval)
        return bool(check())

    def split(self, hard: bool = False) -> tuple[list[Node], list[Node]]:
        """Restart the network as two isolated halves on fresh ports.

        Every split gets ports no earlier phase used. Nodes gossip the peer
        addresses they remember, so after one split heals, each half knows the
        other half's old partition ports; reusing them lets the halves dial
        across and bridges the next split.

        The split count is kept in the work directory, so a rerun on an
        existing chain (--phases) does not start again from the first ports.
        """
        counter = Path(self.args.work_dir) / "splits.count"
        splits = int(counter.read_text()) + 1 if counter.exists() else 1
        counter.write_text(str(splits))
        # Partition ports live above the normal P2P and RPC ranges.
        left_offset = PARTITION_OFFSET + 20 * (splits - 1)
        right_offset = left_offset + 10
        if P2P_BASE + right_offset + len(self.nodes) > 65000:
            raise RuntimeError("out of fresh partition ports")
        half = len(self.nodes) // 2
        left, right = self.nodes[:half], self.nodes[half:]
        for node in self.nodes:
            node.kill() if hard else node.stop()
        for node in left:
            node.start([n.index for n in left if n is not node], port_offset=left_offset)
        for node in right:
            node.start([n.index for n in right if n is not node], port_offset=right_offset)
        self.wait_rpc(self.nodes)
        return left, right

    def heal(self, hard: bool = False) -> None:
        for node in self.nodes:
            node.kill() if hard else node.stop()
        self.start_all()

    def stop_miners(self) -> None:
        for miner in self.miners.values():
            miner.stop()
        self.miners.clear()

    def wait_height(self, node: Node, height: int, deadline: float) -> bool:
        end = time.time() + deadline
        while time.time() < end:
            tip = node.tip()
            if tip and tip[0] >= height:
                return True
            time.sleep(1)
        return False

    def converge(self, nodes: list[Node] | None = None, deadline: float = 180) -> tuple[bool, str]:
        nodes = nodes or self.nodes
        end = time.time() + deadline
        tips: list = []
        previous_tips = None
        tie_attempted = False
        tie_note = ""
        while time.time() < end:
            tips = [n.tip() for n in nodes]
            if all(tips) and len({t[1] for t in tips}) == 1:
                return True, f"height={tips[0][0]} hash={tips[0][1][:16]}{tie_note}"
            if all(tips) and tips == previous_tips and not self.miners and not tie_attempted:
                views = [(node.index, tip, node.chainwork()) for node, tip in zip(nodes, tips)]
                tied = tied_heaviest_tip(views)
                # RPC samples are separate reads. Do not act on work sampled
                # across a changing tip while pending blocks are connecting.
                if tied is not None and [node.tip() for node in nodes] == tips:
                    index, original_work = tied
                    miner_node = next(node for node in nodes if node.index == index)
                    tie_attempted = True
                    self.start_miner(index)
                    try:
                        advanced = self.wait_for(
                            lambda: (work := miner_node.chainwork()) is not None and work > original_work,
                            120,
                        )
                    finally:
                        self.stop_miner(index)
                    if not advanced:
                        return False, "equal-work tie: lab miner did not produce greater verified work"
                    tie_note = " (equal-work tie resolved with additional verified PoW)"
                    end = time.time() + deadline
            previous_tips = tips
            time.sleep(2)
        summary = "tips=" + ", ".join(
            f"n{n.index}:{t[0] if t else '?'}/{t[1][:10] if t else '?'}" for n, t in zip(nodes, tips)
        )
        return False, summary

    def record(self, phase: str, ok: bool, detail: str) -> None:
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {phase}: {detail}", flush=True)
        self.results.append((phase, ok, detail))

    def newest_block_file(self, node: Node) -> Path | None:
        files = sorted(node.data_dir.rglob("blk*.dat"))
        return files[-1] if files else None

    # -- phases ----------------------------------------------------------
    def phase_baseline(self) -> None:
        self.start_miner(0)
        target = 15 if self.args.quick else 40
        reached = self.wait_height(self.nodes[0], target, 600)
        self.stop_miners()
        ok, detail = self.converge()
        self.record("1 baseline mine + converge", reached and ok, detail)

    def phase_crash_loop(self) -> None:
        victim = self.nodes[-1]
        self.start_miner(0)
        self.start_miner(1)
        loops = 3 if self.args.quick else 8
        for _ in range(loops):
            time.sleep(self.rng.uniform(2, 8))
            victim.kill()
            time.sleep(self.rng.uniform(0.5, 3))
            victim.start()
        time.sleep(10)
        self.stop_miners()
        self.wait_rpc([victim])
        ok, detail = self.converge(deadline=240)
        self.record(f"2 crash-loop ({loops}x SIGKILL during mining)", ok, detail)

    def phase_partition(self) -> None:
        left, right = self.split()
        split = left[0].tip()
        split_height = split[0] if split else None
        self.start_miner(left[0].index)
        self.start_miner(right[0].index)
        time.sleep(20 if self.args.quick else 60)
        peer_view = {n.index: n.rpc_call("getpeerinfo") for n in self.nodes}
        with open(Path(self.args.work_dir) / "partition_peerinfo.json", "w") as handle:
            json.dump(peer_view, handle, indent=1)
        self.stop_miners()
        l_ok, _ = self.converge(left, 120)
        r_ok, _ = self.converge(right, 120)
        lt, rt = left[0].tip(), right[0].tip()
        diverged = bool(lt and rt and lt[1] != rt[1])
        # Both halves must have mined past the split, or healing is a plain
        # catch-up rather than a reorg between competing chains.
        both_grew = bool(
            split_height is not None and lt and rt
            and lt[0] > split_height and rt[0] > split_height
        )
        self.heal()
        ok, detail = self.converge(deadline=300)
        self.record(
            "3 partition + heal (competing chains reorg to one tip)",
            ok and l_ok and r_ok and diverged and both_grew,
            f"split={split_height} left={lt[0] if lt else '?'} right={rt[0] if rt else '?'} "
            f"diverged_before_heal={diverged} {detail}",
        )

    def phase_torn_write(self) -> None:
        victim = self.nodes[1]
        self.start_miner(0)
        time.sleep(5)
        victim.kill()
        newest = self.newest_block_file(victim)
        if newest is not None:
            with open(newest, "ab") as handle:
                handle.write(os.urandom(777))
        victim.start()
        time.sleep(15)
        self.stop_miners()
        alive = victim.alive()
        try:
            self.wait_rpc([victim], 120)
            ok, detail = self.converge(deadline=240)
        except RuntimeError as err:
            ok, detail = False, str(err)
        self.record(
            "4 trailing garbage (appended to newest block file after SIGKILL)",
            ok and alive,
            f"file={newest.name if newest else 'none'} alive={alive} {detail}",
        )

    def phase_miner_host_crash(self) -> None:
        host = self.nodes[0]
        self.start_miner(0)
        time.sleep(6)
        host.kill()
        time.sleep(3)
        host.start()
        self.wait_rpc([host])
        restarted = host.tip()
        resumed = bool(restarted) and self.wait_height(host, restarted[0] + 1, 60)
        miner_alive = self.miners[0].alive()
        self.stop_miners()
        ok, detail = self.converge(deadline=240)
        self.record(
            "5 miner host SIGKILL mid-template",
            ok and resumed and miner_alive,
            f"mining_resumed={resumed} miner_alive={miner_alive} {detail}",
        )

    def phase_freeze(self) -> None:
        """SIGSTOP a node (hung process, not a crash) while others mine."""
        victim = self.nodes[2]
        self.start_miner(0)
        time.sleep(3)
        victim.proc.send_signal(signal.SIGSTOP)
        time.sleep(30)
        victim.proc.send_signal(signal.SIGCONT)
        time.sleep(10)
        self.stop_miners()
        ok, detail = self.converge(deadline=240)
        self.record("7 freeze (SIGSTOP 30s, SIGCONT) while mining", ok and victim.alive(), detail)

    def phase_junk_flood(self) -> None:
        """Garbage, short-write and slow-drip connections at one node.

        All of it lands before the encrypted handshake. The node first reads a
        fixed-size client hello (CLIENT_HELLO_BYTES, 1,233 bytes) with no
        length field, so nothing here reaches a length prefix: the first one
        is the encrypted record header, which needs a valid hello and is
        masked with a session key. Hostile traffic after the handshake is
        phase 11.
        """
        target = self.nodes[1]
        port = target.p2p + target.port_offset
        stop = threading.Event()
        stats = {"opened": 0, "refused": 0}
        stats_lock = threading.Lock()

        def bump(key: str) -> None:
            with stats_lock:
                stats[key] += 1

        def worker(kind: int) -> None:
            rng = random.Random(kind)
            while not stop.is_set():
                try:
                    sock = socket.create_connection(("127.0.0.1", port), timeout=2)
                    bump("opened")
                except OSError:
                    bump("refused")
                    time.sleep(0.2)
                    continue
                try:
                    if kind % 3 == 0:  # random garbage
                        sock.sendall(os.urandom(rng.randint(1, 65536)))
                    elif kind % 3 == 1:  # short write: an incomplete hello, then close
                        sock.sendall(b"\xff" * 64 + os.urandom(64))
                    else:  # slow drip: one byte per 0.5 s
                        for _ in range(20):
                            if stop.is_set():
                                break
                            sock.sendall(os.urandom(1))
                            time.sleep(0.5)
                    time.sleep(0.1)
                except OSError:
                    pass
                finally:
                    sock.close()

        threads = [threading.Thread(target=worker, args=(k,), daemon=True) for k in range(48)]
        self.start_miner(0)
        before = target.tip()
        for thread in threads:
            thread.start()
        responsive = []
        for _ in range(20 if self.args.quick else 60):
            time.sleep(1)
            responsive.append(target.tip() is not None)
        stop.set()
        for thread in threads:
            thread.join(timeout=15)
        after = target.tip()
        self.stop_miners()
        ok, detail = self.converge(deadline=240)
        advanced = bool(before and after and after[0] > before[0])
        rpc_ok = sum(responsive) / max(1, len(responsive))
        self.record(
            "8 junk flood (48 garbage/short-write/slow-drip connection loops, pre-handshake)",
            ok and advanced and rpc_ok >= 0.9 and target.alive(),
            f"tcp_connects={stats['opened']} refused={stats['refused']} "
            f"tip_advanced={advanced} rpc_responsive={rpc_ok:.0%} {detail}",
        )

    def phase_truncated_tail(self) -> None:
        """Cut the newest block file mid-record: bytes the database points at are gone."""
        victim = self.nodes[3]
        self.start_miner(0)
        time.sleep(5)
        victim.kill()
        newest = self.newest_block_file(victim)
        cut = self.rng.randint(1, 64)
        size = newest.stat().st_size if newest else 0
        if newest is not None and size > cut:
            with open(newest, "r+b") as handle:
                handle.truncate(size - cut)
        victim.start()
        time.sleep(15)
        self.stop_miners()
        alive = victim.alive()
        try:
            self.wait_rpc([victim], 120)
            ok, detail = self.converge(deadline=240)
        except RuntimeError as err:
            ok, detail = False, str(err)
        # FABLE-065: the lost record must be restored at startup, so the first
        # block after the restart connects without a storage fault.
        activity = victim.data_dir / "logs" / "activity.log"
        faults = activity.read_text(errors="replace").count("local storage fault") if activity.exists() else -1
        restored = bool(newest) and newest.stat().st_size >= size
        self.record(
            "10 truncated tail record (newest block file cut mid-record after SIGKILL)",
            ok and alive and size > cut and faults == 0 and restored,
            f"file={newest.name if newest else 'none'} cut_bytes={cut} alive={alive} "
            f"record_restored={restored} storage_faults={faults} {detail}",
        )

    def phase_post_handshake_battery(self) -> None:
        """Hostile messages inside an authenticated, encrypted session."""
        target = self.nodes[1]
        tool = Path(self.args.bin_dir) / "atho-net-attack"
        if not tool.exists():
            self.record("11 post-handshake battery (atho-net-attack)", False,
                        "atho-net-attack not built (needs --features devtools)")
            return
        self.start_miner(0)
        before = target.tip()
        try:
            run = subprocess.run(
                [str(tool), "--target", f"127.0.0.1:{target.p2p + target.port_offset}", "--network", "regnet"],
                capture_output=True, text=True, timeout=300,
            )
            output, code = run.stdout + run.stderr, run.returncode
        except subprocess.TimeoutExpired as err:
            output, code = str(err.stdout or "") + "\n[timeout]", -1
        (Path(self.args.work_dir) / "net_attack.log").write_text(output)
        time.sleep(5)
        after = target.tip()
        self.stop_miners()
        ok, detail = self.converge(deadline=240)
        healthy = output.count("node healthy (handshake + ping/pong ok)")
        liveness_lines = output.count("liveness")
        final = re.search(r"final liveness: (.*)", output)
        final_ok = bool(final) and "node healthy" in final.group(1)
        advanced = bool(before and after and after[0] > before[0])
        self.record(
            "11 post-handshake battery (atho-net-attack at one node)",
            ok and code == 0 and final_ok and advanced and target.alive(),
            f"exit={code} healthy_after={healthy}/{liveness_lines} "
            f"final={'healthy' if final_ok else (final.group(1)[:60] if final else 'missing')} "
            f"tip_advanced={advanced} {detail}",
        )

    def fund_wallet(self, need: int, deadline: float) -> list[str]:
        """Mine until the wallet has `need` matured coinbases; return them."""
        coins = self.wallet.spendable(self.nodes[0])
        if len(coins) < need:
            self.start_miner(0)
            self.start_miner(1)
            end = time.time() + deadline
            while len(coins) < need and time.time() < end:
                time.sleep(10)
                coins = self.wallet.spendable(self.nodes[0])
            self.stop_miners()
        return coins

    def phase_transactions(self) -> None:
        """Relay, a rejected conflicting spend, and confirmation."""
        coins = self.fund_wallet(8, 900)
        ok, detail = self.converge(deadline=240)
        if len(coins) < 8 or not ok:
            self.record("12 transactions (relay, conflict, confirm)", False,
                        f"funding failed: spendable={len(coins)} {detail}")
            return
        # Keep the two last coins for the partition phase.
        self.partition_coins = coins[-2:]
        pay_to = self.reward_addresses[1]
        # Sign the conflicting spend first, from a copy of the wallet, so the
        # wallet cannot refuse it on seeing the first spend in a mempool.
        twin = self.wallet.copy("stress-twin.wallet")
        _, raw_conflict, err = self.wallet.send(self.nodes[2], self.reward_addresses[2], "2", coins[0],
                                                dry_run=True, wallet=twin)
        sent, errors = [], [err] if err else []
        for coin in coins[:4]:
            txid, _, err = self.wallet.send(self.nodes[1], pay_to, "1", coin)
            if txid:
                sent.append(txid)
            else:
                errors.append(err)
        relayed = len(sent) == 4 and self.wait_for(
            lambda: all((n.mempool() or set()) >= set(sent) for n in self.nodes), 60)
        # The same coin again, at a different node, as an already-signed tx.
        conflict_rejected, conflict_error = False, "no raw tx"
        if raw_conflict:
            code, out, err = self.nodes[2].rpc_full("sendrawtransaction", raw_conflict)
            code_match = re.search(r"ATHO-[A-Z]+-\d+", err + out)
            conflict_error = (code_match.group(0) if code_match else (err or out)[-120:]) \
                .replace("\n", " ").replace("|", "/")
            # It must be refused, and refused as a conflict, not for some
            # unrelated reason such as a malformed transaction.
            conflict_rejected = code != 0 and bool(re.search(r"MEM-001|conflict", err + out, re.I))
        self.start_miner(0)
        confirmed = bool(sent) and self.wait_for(
            lambda: all(n.tx_source(t) == "chain" for n in self.nodes for t in sent), 180)
        self.stop_miners()
        ok, detail = self.converge(deadline=240)
        drained = all(n.mempool() == set() for n in self.nodes)
        self.record(
            "12 transactions (relay to all mempools, conflicting spend rejected, confirmed)",
            ok and relayed and conflict_rejected and confirmed and drained,
            f"sent={len(sent)}/4 relayed={relayed} conflict_rejected={conflict_rejected} "
            f"({conflict_error}) confirmed={confirmed} mempools_empty={drained} "
            f"{'errors=' + '; '.join(errors)[:160] + ' ' if errors else ''}{detail}",
        )

    def phase_double_spend_partition(self) -> None:
        """Spend one coin differently on each side of a split, then heal."""
        coins = getattr(self, "partition_coins", [])
        if len(coins) < 2:
            # Phase 12 did not run in this invocation (see --phases).
            coins = self.fund_wallet(2, 900)[-2:]
            self.converge(deadline=240)
        if len(coins) < 2:
            self.record("13 double-spend across a partition", False, "no funded coins")
            return
        shared, solo = coins
        left, right = self.split()
        twin = self.wallet.copy("stress-twin2.wallet")
        # Left: A spends the shared coin, C spends a coin nobody else touches.
        tx_a, _, err_a = self.wallet.send(left[0], self.reward_addresses[1], "1", shared)
        tx_c, _, err_c = self.wallet.send(left[0], self.reward_addresses[1], "1", solo)
        # Right: B spends the same shared coin to a different address.
        tx_b, _, err_b = self.wallet.send(right[0], self.reward_addresses[3], "2", shared, wallet=twin)
        if not (tx_a and tx_b and tx_c):
            self.heal()
            self.converge(deadline=300)
            # A mempool conflict on B means the right side already saw A:
            # the split leaked, which is a harness fault, not a node fault.
            self.record("13 double-spend across a partition", False,
                        f"send failed: A={err_a or 'ok'} B={err_b or 'ok'} C={err_c or 'ok'}")
            return
        self.start_miner(left[0].index)
        self.start_miner(right[0].index)
        mined = self.wait_for(
            lambda: left[1].tx_source(tx_a) == "chain" and left[1].tx_source(tx_c) == "chain"
            and right[1].tx_source(tx_b) == "chain", 180)
        # Stop the left side so the right side's chain ends up longer.
        self.stop_miner(left[0].index)
        self.converge(left, 120)
        left_tip = left[0].tip()
        right_longer = bool(left_tip) and self.wait_height(right[0], left_tip[0] + 3, 240)
        self.stop_miners()
        self.converge(right, 120)
        # Each side must hold its own spend and know nothing of the other's.
        isolated = right[1].tx_source(tx_a) is None and left[1].tx_source(tx_b) is None
        lt, rt = left[0].tip(), right[0].tip()
        self.heal()
        ok, detail = self.converge(deadline=300)
        b_wins = all(n.tx_source(tx_b) == "chain" for n in self.nodes)
        # The loser's input is now spent on chain. It must not be reported as
        # confirmed anywhere, and must not sit in any mempool.
        loser_after_heal = {n.index: n.tx_source(tx_a) for n in self.nodes}
        # C was only ever mined on the losing side. The reorg must hand it
        # back to the mempool of the nodes that disconnected it.
        c_returned = any(n.tx_source(tx_c) == "mempool" for n in left)
        self.start_miner(left[0].index)
        c_reconfirmed = self.wait_for(lambda: all(n.tx_source(tx_c) == "chain" for n in self.nodes), 180)
        self.stop_miners()
        ok2, detail = self.converge(deadline=240)
        loser_at_end = {n.index: n.tx_source(tx_a) for n in self.nodes}
        loser_details = {n.index: n.rpc_call("getrawtransaction", tx_a) for n in self.nodes}
        with open(Path(self.args.work_dir) / "phase13_txids.json", "w") as handle:
            json.dump({"loser_A": tx_a, "winner_B": tx_b, "bystander_C": tx_c,
                       "loser_after_heal": loser_after_heal, "loser_at_end": loser_at_end,
                       "loser_getrawtransaction_at_end": loser_details}, handle, indent=1)
        a_gone = all(v is None for v in loser_after_heal.values()) and all(v is None for v in loser_at_end.values())

        def show(view: dict) -> str:
            return ",".join(f"n{i}:{v or 'unknown'}" for i, v in view.items())

        self.record(
            "13 double-spend across a partition (longer side wins, loser dropped, bystander tx re-mined)",
            ok and ok2 and mined and right_longer and isolated and b_wins and a_gone and c_reconfirmed,
            f"left={lt[0] if lt else '?'} right={rt[0] if rt else '?'} both_mined={mined} "
            f"isolated={isolated} winner_on_chain_everywhere={b_wins} "
            f"loser_after_heal=[{show(loser_after_heal)}] loser_at_end=[{show(loser_at_end)}] "
            f"bystander_returned_to_mempool={c_returned} bystander_reconfirmed={c_reconfirmed} {detail}",
        )

    # Answer fields that describe one node's own history, not the chain:
    # its last reorg, the stale blocks and side branches it happens to have
    # seen, the peers it has heard of, its own propagation timings.
    # Everything else must be identical on every node.
    PER_NODE_FIELDS = re.compile(
        r"reorg|retained_raw_bytes|known_nodes|peer|uptime|blockers|connections"
        r"|competing_forks|propagation|tip_stable_seconds", re.I)

    SETTLEMENT_VERDICT = re.compile(r"status|eligible|health|evidence|warnings", re.I)

    def phase_cross_node_answers(self) -> None:
        """Ask every node the same read-only questions; answers must match.

        Nodes 0,1 were on the losing side of the phase 13 split and nodes 2,3
        on the winning side, so after the heal any chain-state answer that
        differs between them is one node still describing a dead branch
        (the FABLE-064 class of bug).
        """
        name = "14 cross-node answers (RPC + HTTP API identical after reorgs)"
        ok, detail = self.converge(deadline=240)
        tip = self.nodes[0].tip()
        if not ok or not tip:
            self.record(name, False, f"not converged: {detail}")
            return
        height = tip[0]
        txids: dict = {}
        marker = Path(self.args.work_dir) / "phase13_txids.json"
        if marker.exists():
            txids = json.loads(marker.read_text())
        loser, winner, bystander = (txids.get(k) for k in ("loser_A", "winner_B", "bystander_C"))
        rpc: list[tuple[str, ...]] = [
            ("getblockchaininfo",), ("getinflationinfo",), ("gettxoutsetinfo",), ("getchaintxstats",),
            ("getdifficulty",), ("getchainwork",), ("getconsensusstatus",), ("getnetworkhashps",),
            ("getmempoolinfo",), ("getrawmempool",), ("getchaintips",), ("getblockstats", str(height)),
        ]
        recent = range(max(0, height - 11), height + 1)
        rpc += [("getblock", str(h)) for h in recent] + [("getblockheader", str(h)) for h in recent]
        api = ["/api/v1/chain/tip", "/api/v1/network/stats", "/api/v1/blocks/latest?limit=10",
               "/api/v1/inflation", "/api/v1/mempool/summary",
               f"/api/v1/headers?start={max(0, height - 4)}&count=5"]
        addresses = list(self.reward_addresses)
        address_file = Path(self.args.work_dir) / "stress.address"
        if address_file.exists():
            addresses.append(address_file.read_text().strip())
        for address in addresses:
            api += [f"/api/v1/address/{address}", f"/api/v1/address/{address}/utxos"]
        if winner:
            raw = self.nodes[2].rpc_call("getrawtransaction", winner)
            coin = json.loads(raw)["transaction"]["inputs"][0] if raw else None
            for txid in (winner, bystander, loser):
                rpc += [("gettxout", txid, "0"), ("getsettlementassurance", txid)]
            for txid in (winner, bystander):
                rpc.append(("getrawtransaction", txid))
                api += [f"/api/v1/tx/{txid}", f"/api/v1/tx/{txid}/summary"]
            if coin:
                spent = (coin["previous_txid"], str(coin["output_index"]))
                rpc += [("gettxout", *spent), ("gettxspendingprevout", *spent)]
                api += [f"/api/v1/outpoint/{spent[0]}/{spent[1]}", f"/api/v1/tx/{spent[0]}/spending/{spent[1]}"]

        def flatten(prefix: str, value, out: dict) -> None:
            if isinstance(value, dict):
                for key, inner in value.items():
                    flatten(f"{prefix}.{key}", inner, out)
            elif isinstance(value, list):
                for position, inner in enumerate(value):
                    flatten(f"{prefix}[{position}]", inner, out)
            else:
                out[prefix] = value

        def answer(node: Node, kind: str, item) -> dict:
            if kind == "rpc":
                code, out, err = node.rpc_full(*item)
                raw = out if code == 0 else "ERROR " + (err or out).strip()[-200:]
            else:
                raw = node.api_get(item)
            try:
                fields: dict = {}
                flatten("", json.loads(raw), fields)
                return fields
            except ValueError:
                return {"": raw}

        questions = fields_compared = 0
        differences: list[str] = []
        unanswered: list[str] = []
        for kind, items in (("rpc", rpc), ("api", api)):
            for item in items:
                label = item if kind == "api" else " ".join(part[:16] for part in item)
                views = [answer(node, kind, item) for node in self.nodes]
                questions += 1
                if any(str(view.get("", "")).startswith(("ERROR", "HTTP", "unreachable")) for view in views):
                    unanswered.append(label[:60])
                for key in sorted(set().union(*views)):
                    if self.PER_NODE_FIELDS.search(key):
                        continue
                    # A node that recently reorged is deliberately more
                    # cautious (its reorg guard), so the settlement verdict
                    # is per node. The facts under it are still compared.
                    if item[0] == "getsettlementassurance" and self.SETTLEMENT_VERDICT.search(key):
                        continue
                    fields_compared += 1
                    seen = [json.dumps(view.get(key, "<absent>")) for view in views]
                    if len(set(seen)) > 1:
                        differences.append(f"{label[:60]} {key}: " + " | ".join(v[:40] for v in seen))
        # The loser must be unknown or explicitly "not on the active chain"
        # on every node; it may never come back as a confirmed transaction.
        loser_views = []
        if loser:
            for node in self.nodes:
                code, out, _ = node.rpc_full("getrawtransaction", loser)
                body = node.api_get(f"/api/v1/tx/{loser}/summary")
                loser_views.append(code != 0 and body.startswith(("HTTP 404", "HTTP 409")))
        with open(Path(self.args.work_dir) / "cross_node_differences.txt", "w") as handle:
            handle.write("\n".join(differences) + "\n")
        self.record(
            name,
            not differences and not unanswered and all(loser_views) and fields_compared > 500,
            f"height={height} questions={questions} fields_compared={fields_compared} "
            f"differences={len(differences)} unanswered={unanswered or 'none'} "
            f"loser_rejected_on={sum(loser_views)}/{len(loser_views)} "
            + ("first: " + differences[0][:200] if differences else ""),
        )

    def restart_all(self, extra_env: dict[str, str]) -> None:
        """Restart every node with the given extra environment."""
        self.stop_miners()
        for node in self.nodes:
            node.kill()
            node.extra_env = dict(extra_env)
        for node in self.nodes:
            node.start(self.full_mesh(node.index), port_offset=0)
        self.wait_rpc(self.nodes)

    def phase_mempool_pressure(self) -> None:
        """Fill the mempool to its transaction limit, then push at it.

        The node will not accept a limit below 1,000 transactions, so this
        phase needs just over 1,000 coins: 16 matured coinbases are each
        split into 64 outputs and confirmed. Every node is restarted with
        the limit at 1,000. Four cheap transactions and 996 ordinary ones
        fill it. A transaction cheaper than all of them must be refused.
        Four dear ones must get in and push out exactly the four cheap ones
        (FABLE-030). No mempool may ever exceed the limit, every node must
        end with the same 1,000 survivors, and those must be mined.
        """
        name = "15 mempool pressure (1,000-tx limit: cheap tx refused, dear txs evict the cheapest)"
        limit, cheap_n, dear_n, workers = 1000, 4, 4, 4
        need = limit + 1 + dear_n
        roots = self.fund_wallet(16, 1200)[:16]
        own = (Path(self.args.work_dir) / "stress.address").read_text().strip()
        self.converge(deadline=240)
        entry = self.nodes[1]
        fanouts = set()
        for root in roots:
            code, out, _ = self.wallet.run(
                "send", "--network", "regnet", "--rpc-url", f"127.0.0.1:{entry.rpc}",
                "--input", root, "--address", own, "--amount", "0.05",
                "--change-outputs", "63", "--fee-rate", "5")
            found = re.search(r"^submitted_txid=(\w+)$", out, re.M)
            if code == 0 and found:
                fanouts.add(found.group(1))
        # The wallet spends an output once it has 6 confirmations.
        split_coins = lambda: [c for c in self.wallet.spendable(self.nodes[0]) if c.split(":")[0] in fanouts]
        self.start_miner(0)
        split_done = self.wait_for(lambda: len(split_coins()) >= need, 420, interval=10)
        self.stop_miners()
        self.converge(deadline=240)
        coins = split_coins()
        if not split_done or len(coins) < need:
            self.record(name, False, f"fan-out gave {len(coins)} coins from {len(fanouts)} txs, need {need}")
            return
        self.restart_all({"ATHO_MAX_MEMPOOL_TRANSACTIONS": str(limit)})
        try:
            self.converge(deadline=240)
            target = self.reward_addresses[2]
            largest = 0
            lock = threading.Lock()
            sent: dict[str, float] = {}      # txid -> fee per vbyte actually paid
            group: dict[str, str] = {}
            errors: list[str] = []

            def sizes() -> list[int]:
                nonlocal largest
                counts = [len(node.mempool() or ()) for node in self.nodes]
                largest = max(largest, *counts)
                return counts

            def send(wallet: Path | None, coin: str, rate: int, label: str) -> str | None:
                code, out, err = self.wallet.run(
                    "send", "--network", "regnet", "--rpc-url", f"127.0.0.1:{entry.rpc}",
                    "--input", coin, "--address", target, "--amount", "0.01",
                    "--fee-rate", str(rate), wallet=wallet)
                fields = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
                txid = fields.get("submitted_txid")
                with lock:
                    if code == 0 and txid:
                        sent[txid] = int(fields["fee_atoms"]) / int(fields["vbytes"])
                        group[txid] = label
                    elif label != "pinch":
                        errors.append(f"{label}: {err.strip()[-80:]}")
                return txid if code == 0 else None

            fill = [(coin, 3, "cheap") for coin in coins[:cheap_n]]
            fill += [(coin, 10, "bulk") for coin in coins[cheap_n:limit]]
            copies = [self.wallet.copy(f"stress-load{k}.wallet") for k in range(workers)]

            def work(k: int) -> None:
                for coin, rate, label in fill[k::workers]:
                    send(copies[k], coin, rate, label)

            started = time.time()
            threads = [threading.Thread(target=work, args=(k,)) for k in range(workers)]
            for thread in threads:
                thread.start()
            while any(thread.is_alive() for thread in threads):
                sizes()
                time.sleep(5)
            send_seconds = time.time() - started
            filled = self.wait_for(lambda: sizes() == [limit] * len(self.nodes), 180)
            # Cheaper than everything in a full mempool: must be refused.
            pinch_coin = coins[limit]
            code, out, pinch_err = self.wallet.run(
                "send", "--network", "regnet", "--rpc-url", f"127.0.0.1:{entry.rpc}",
                "--input", pinch_coin, "--address", target, "--amount", "0.01", "--fee-rate", "1")
            pinch_refused = code != 0 and "submitted_txid=" not in out
            pinch_code = re.search(r"ATHO-[A-Z]+-\d+", pinch_err + out)
            after_pinch = sizes()
            for coin in coins[limit + 1:limit + 1 + dear_n]:
                send(None, coin, 50, "dear")
            by = lambda label: {txid for txid, g in group.items() if g == label}
            cheap, bulk, dear = by("cheap"), by("bulk"), by("dear")
            ordered = bool(cheap and bulk and dear) and (
                max(sent[t] for t in cheap) < min(sent[t] for t in bulk)
                and max(sent[t] for t in bulk) < min(sent[t] for t in dear))
            survivors = bulk | dear
            settled = self.wait_for(
                lambda: sizes() and all(node.mempool() == survivors for node in self.nodes), 180)
            pools = [node.mempool() or set() for node in self.nodes]
            wrong = [len(pool ^ survivors) for pool in pools]
            cheap_dropped = all(node.tx_source(txid) is None for node in self.nodes for txid in cheap)
            before = self.nodes[0].tip()
            self.start_miner(0)
            emptied = self.wait_for(lambda: sizes() == [0] * len(self.nodes), 600)
            self.stop_miners()
            ok, detail = self.converge(deadline=240)
            after = self.nodes[0].tip()
            sample = sorted(dear) + sorted(bulk)[:: max(1, len(bulk) // 24)]
            confirmed = all(node.tx_source(txid) == "chain" for node in self.nodes for txid in sample)
            cheap_unmined = all(node.tx_source(txid) is None for node in self.nodes for txid in cheap)
            rate = lambda ids: f"{min(sent[t] for t in ids):.1f}-{max(sent[t] for t in ids):.1f}" if ids else "none"
            self.record(
                name,
                ok and not errors and len(sent) == limit + dear_n and filled and pinch_refused
                and ordered and settled and cheap_dropped and emptied and confirmed
                and cheap_unmined and largest <= limit,
                f"sent={len(sent)}/{limit + dear_n} in {send_seconds:.0f}s filled_all_nodes={filled} "
                f"cheaper_tx_refused={pinch_refused} ({pinch_code.group(0) if pinch_code else pinch_err.strip()[-60:]}) "
                f"sizes_after_refusal={after_pinch} fee_per_vbyte cheap={rate(cheap)} bulk={rate(bulk)} dear={rate(dear)} "
                f"same_survivors_everywhere={settled} differing_txs_per_node={wrong} "
                f"largest_mempool_seen={largest} cheap_dropped={cheap_dropped} "
                f"mempools_emptied_by_mining={emptied} blocks={after[0] - before[0] if before and after else '?'} "
                f"sampled_confirmed={confirmed} ({len(sample)} txs) cheap_never_mined={cheap_unmined} "
                f"errors={errors[:3] or 'none'} {detail}",
            )
        finally:
            self.restart_all({})
            self.converge(deadline=240)

    def phase_chaos(self) -> None:
        """Faults on top of each other, with miners and transactions running.

        Every earlier phase applies one fault and lets the network settle.
        This one does not wait. For a fixed time it picks faults at random
        (seeded): SIGKILL one or two nodes, SIGKILL plus a truncated or
        garbage-extended block file, a frozen process, a burst of junk
        connections, and a hard partition (every node SIGKILLed into two
        halves) that is healed the same way, after which the nodes of the
        shorter side are SIGKILLed again a moment into their reorg. Two
        miners run throughout and a wallet keeps sending transactions through
        whichever node is up.

        The pass condition is only the end state: every node back up and on
        one tip, every transaction either confirmed on all nodes or unknown
        on all nodes, mempools drained. The verify checks that follow replay
        the whole chain on each node.
        """
        name = "16 chaos (overlapping kills, file damage, freezes, hard partitions, kills during reorg)"
        duration = 360 if self.args.quick else 1200
        coins = self.fund_wallet(12 if self.args.quick else 40, 600)
        self.converge(deadline=240)
        start = self.nodes[0].tip()
        rng = random.Random(self.args.seed + 16)
        stop = threading.Event()
        sent: list[str] = []
        send_failures = [0]
        twin = self.wallet.copy("stress-chaos.wallet")

        def fault_lines() -> int:
            total = 0
            for node in self.nodes:
                activity = node.data_dir / "logs" / "activity.log"
                if activity.exists():
                    total += activity.read_text(errors="replace").count("local storage fault")
            return total

        def spender() -> None:
            pick = random.Random(self.args.seed + 17)
            for coin in coins:
                if stop.wait(pick.uniform(3, 9)):
                    return
                try:
                    node = pick.choice(self.nodes)
                    txid, _, _ = self.wallet.send(node, self.reward_addresses[3], "1", coin, wallet=twin)
                except Exception:  # a node vanished mid-call
                    txid = None
                if txid:
                    sent.append(txid)
                else:
                    send_failures[0] += 1

        def ensure_miners() -> None:
            for index in (0, 2):
                miner = self.miners.get(index)
                if miner is None or not miner.alive():
                    self.stop_miner(index)
                    self.start_miner(index)

        def damage(node: Node, kind: str) -> None:
            newest = self.newest_block_file(node)
            if newest is None:
                return
            size = newest.stat().st_size
            if kind == "truncate":
                cut = rng.randint(1, 4000)
                if size > cut + 8:
                    with open(newest, "r+b") as handle:
                        handle.truncate(size - cut)
            else:
                with open(newest, "ab") as handle:
                    handle.write(os.urandom(rng.randint(1, 3000)))

        def junk(node: Node) -> None:
            port = node.p2p + node.port_offset
            for _ in range(300):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1) as sock:
                        sock.sendall(os.urandom(rng.randint(1, 4096)))
                except OSError:
                    pass

        counts: dict[str, int] = {}
        faults_before = fault_lines()
        thread = threading.Thread(target=spender, daemon=True)
        thread.start()
        deadline = time.time() + duration
        frozen: list[Node] = []
        error = ""
        try:
            while time.time() < deadline:
                ensure_miners()
                action = rng.choices(
                    ["kill", "kill_two", "truncate", "garbage", "freeze", "junk", "partition"],
                    weights=[4, 2, 3, 2, 2, 1, 3])[0]
                counts[action] = counts.get(action, 0) + 1
                victim = rng.choice(self.nodes)
                if action == "kill":
                    victim.kill()
                    time.sleep(rng.uniform(0, 4))
                    victim.start()
                elif action == "kill_two":
                    pair = rng.sample(self.nodes, 2)
                    for node in pair:
                        node.kill()
                    time.sleep(rng.uniform(0, 4))
                    for node in pair:
                        node.start()
                elif action in ("truncate", "garbage"):
                    victim.kill()
                    damage(victim, action)
                    victim.start()
                elif action == "freeze":
                    if victim.alive():
                        victim.proc.send_signal(signal.SIGSTOP)
                        frozen.append(victim)
                        time.sleep(rng.uniform(5, 15))
                        victim.proc.send_signal(signal.SIGCONT)
                        frozen.remove(victim)
                elif action == "junk":
                    junk(victim)
                else:
                    left, right = self.split(hard=True)
                    ensure_miners()
                    time.sleep(rng.uniform(15, 40))
                    if rng.random() < 0.5:
                        inner = rng.choice(self.nodes)
                        inner.kill()
                        damage(inner, "truncate")
                        inner.start()
                        counts["truncate_inside_partition"] = counts.get("truncate_inside_partition", 0) + 1
                    lt, rt = left[0].tip(), right[0].tip()
                    self.heal(hard=True)
                    losers = left if (lt[0] if lt else 0) <= (rt[0] if rt else 0) else right
                    time.sleep(rng.uniform(0.5, 5))
                    for node in losers:
                        node.kill()
                    time.sleep(rng.uniform(0, 2))
                    for node in losers:
                        node.start()
                    counts["kill_during_reorg"] = counts.get("kill_during_reorg", 0) + len(losers)
                time.sleep(rng.uniform(2, 8))
        except Exception as err:  # still restore the network below
            error = f"{type(err).__name__}: {err}"
        finally:
            stop.set()
            for node in frozen:
                if node.alive():
                    node.proc.send_signal(signal.SIGCONT)
            thread.join(timeout=240)
            self.stop_miners()
        # Put the network back: every node up, full mesh, normal ports.
        if any(node.port_offset != 0 for node in self.nodes):
            self.heal(hard=True)
        for node in self.nodes:
            if not node.alive():
                node.start(self.full_mesh(node.index), port_offset=0)
        self.wait_rpc(self.nodes, 180)
        ok, detail = self.converge(deadline=360)
        self.start_miner(0)
        drained = self.wait_for(lambda: all(node.mempool() == set() for node in self.nodes), 180)
        self.stop_miners()
        ok2, detail = self.converge(deadline=360)
        end = self.nodes[0].tip()
        views = {txid: [node.tx_source(txid) for node in self.nodes] for txid in sent}
        split_views = {txid[:12]: view for txid, view in views.items() if len(set(view)) > 1}
        confirmed = sum(1 for view in views.values() if set(view) == {"chain"})
        lost = sum(1 for view in views.values() if set(view) == {None})
        all_up = all(node.alive() for node in self.nodes)
        summary = " ".join(f"{key}={value}" for key, value in sorted(counts.items()))
        self.record(
            name,
            ok and ok2 and not error and all_up and drained and not split_views,
            f"seconds={duration} faults: {summary} | blocks={end[0] - start[0] if start and end else '?'} "
            f"txs_sent={len(sent)} confirmed_everywhere={confirmed} unknown_everywhere={lost} "
            f"nodes_disagree_on={split_views or 'none'} send_failures={send_failures[0]} "
            f"mempools_drained={drained} all_nodes_up={all_up} "
            f"storage_fault_lines={fault_lines() - faults_before} error={error or 'none'} {detail}",
        )

    def verify_all(self) -> None:
        """Full contextual replay on every node plus cross-node UTXO agreement.

        `athod verify` only self-tests genesis on a fresh in-memory node, so
        the integrity check uses RPC: `verifychain 3 0` replays every block
        from genesis into scratch storage and compares against the live UTXO
        set; `gettxoutsetinfo` fingerprints must match on all nodes; and with
        no transactions, supply must equal height x the era-1 subsidy.
        """
        for node in self.nodes:
            node.stop()
        self.start_all()
        ok, detail = self.converge(deadline=300)
        self.record("6a restart all + converge", ok, detail)
        fingerprints = {}
        for node in self.nodes:
            tip = node.tip()
            raw = node.rpc_call("verifychain", "3", "0")
            try:
                result = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                result = {}
            # The tip height includes genesis at 0, so a full replay checks
            # height + 1 blocks.
            passed = (
                bool(result.get("verified"))
                and bool(result.get("live_utxo_match"))
                and result.get("scope") == "full_contextual_replay"
                and tip is not None
                and result.get("blocks_checked") == tip[0] + 1
            )
            self.record(
                f"6b verifychain 3 0 node{node.index}",
                passed,
                f"blocks_checked={result.get('blocks_checked')} live_utxo_match="
                f"{result.get('live_utxo_match')} scope={result.get('scope')}",
            )
            raw = node.rpc_call("gettxoutsetinfo")
            try:
                info = json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                info = {}
            fingerprints[node.index] = (
                info.get("height"),
                info.get("utxo_set_hash"),
                int(info["total_amount_atoms"]) if "total_amount_atoms" in info else -1,
            )
        values = set(fingerprints.values())
        height, utxo_hash, total = next(iter(values)) if values else (None, None, -1)
        # Every block pays the 8 ATHO era-1 subsidy. Fees only move existing
        # coins to the miner, so transactions do not change the total.
        expected_total = (height or 0) * SUBSIDY_ATOMS
        self.record(
            "6c identical UTXO set on all nodes, supply == height x subsidy",
            len(values) == 1 and utxo_hash is not None and total == expected_total,
            f"distinct={len(values)} height={height} total_atoms={total} "
            f"expected={expected_total} utxo_set_hash={str(utxo_hash)[:16]}",
        )

    def check_processes(self) -> None:
        """Fail on any node that exited on its own or logged a panic."""
        for node in self.nodes:
            node.check_exit()
        exits = {n.index: n.unexpected_exits for n in self.nodes if n.unexpected_exits}
        self.record(
            "9a no unexpected node exits",
            not exits,
            f"unexpected_exits={exits or 'none'}",
        )
        panics = {}
        for node in self.nodes:
            node.log.flush()
            text = node.log_path.read_text(errors="replace")
            count = text.count("panicked at")
            if count:
                panics[node.index] = count
        self.record("9b no panics in node logs", not panics, f"panics={panics or 'none'}")

    def run(self) -> int:
        started = time.time()
        try:
            self.start_all()
            wanted = set(self.args.phases.split(",")) if self.args.phases else None
            for phase in (
                self.phase_baseline,
                self.phase_crash_loop,
                self.phase_partition,
                self.phase_torn_write,
                self.phase_miner_host_crash,
                self.phase_freeze,
                self.phase_junk_flood,
                self.phase_truncated_tail,
                self.phase_post_handshake_battery,
                self.phase_transactions,
                self.phase_double_spend_partition,
                self.phase_cross_node_answers,
                self.phase_mempool_pressure,
                self.phase_chaos,
            ):
                if wanted is not None and phase.__name__.removeprefix("phase_") not in wanted:
                    continue
                # About 1,000 wallet sends, roughly half an hour: full runs
                # only, unless asked for by name.
                if phase == self.phase_mempool_pressure and self.args.quick and wanted is None:
                    continue
                try:
                    phase()
                except Exception as err:  # keep going; record the failure
                    self.record(phase.__name__, False, f"exception: {err}")
                    self.stop_miners()
            try:
                self.verify_all()
            except Exception as err:  # still write the report
                self.record("6 verify_all", False, f"exception: {err}")
            self.check_processes()
        finally:
            self.stop_miners()
            for node in self.nodes:
                node.kill()
            self.write_report(time.time() - started)
        return 0 if all(ok for _, ok, _ in self.results) else 1

    def write_report(self, elapsed: float) -> None:
        lines = [
            f"\n## Regnet stress run {time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"- nodes={self.args.nodes} seed={self.args.seed} quick={self.args.quick} "
            f"phases={self.args.phases or 'all'} "
            f"bin_dir={self.args.bin_dir} elapsed={elapsed:.0f}s",
            "",
            "| Phase | Result | Detail |",
            "|---|---|---|",
        ]
        for phase, ok, detail in self.results:
            lines.append(f"| {phase} | {'PASS' if ok else 'FAIL'} | {detail} |")
        report = Path(self.args.report)
        report.parent.mkdir(parents=True, exist_ok=True)
        with open(report, "a") as handle:
            handle.write("\n".join(lines) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", default="target/release")
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--nodes", type=int, default=4)
    parser.add_argument("--seed", type=int, default=20270101)
    parser.add_argument("--quick", action="store_true")
    parser.add_argument(
        "--phases",
        help="comma-separated phase names to run (e.g. transactions,double_spend_partition); "
        "default all. With an existing --work-dir this reruns phases on that chain. "
        "The final verification always runs.",
    )
    args = parser.parse_args()
    # Phases use nodes[2], and partitioned miners need distinct payout
    # addresses (one per entry in REWARD_ADDRESSES).
    if not 4 <= args.nodes <= len(REWARD_ADDRESSES):
        parser.error(f"--nodes must be between 4 and {len(REWARD_ADDRESSES)}")
    return Campaign(args).run()


if __name__ == "__main__":
    sys.exit(main())
