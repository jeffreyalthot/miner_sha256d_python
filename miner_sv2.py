#!/usr/bin/env python3
"""Miner SHA256d asynchrone avec client Stratum V2.

Implémente:
- Framing binaire Stratum V2 (header + payload)
- Messages Common, Mining, Job Declaration, Template Distribution (structure)
- Boucle de minage SHA256d multi-workers asyncio
- API/metrics aiohttp pour supervision et contrôle runtime

Note: ce mineur est une base technique complète côté protocoles applicatifs SV2,
mais la sécurisation Noise/TLS dépend de l'infrastructure du pool et des clés
fournies par l'opérateur.
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import hashlib
import json
import logging
import secrets
import signal
import struct
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, Optional

from aiohttp import web


# =====================
# Utils crypto / mining
# =====================

def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def uint256_from_hash_le(h: bytes) -> int:
    return int.from_bytes(h[::-1], "big")


def compact_to_target(nbits: int) -> int:
    exponent = (nbits >> 24) & 0xFF
    mantissa = nbits & 0x007FFFFF
    if nbits & 0x00800000:
        raise ValueError("nbits négatif invalide")
    if exponent <= 3:
        return mantissa >> (8 * (3 - exponent))
    return mantissa << (8 * (exponent - 3))


# =====================
# Stratum V2 primitives
# =====================

class Sv2MessageType:
    # Common messages
    SETUP_CONNECTION = 0x00
    SETUP_CONNECTION_SUCCESS = 0x01
    SETUP_CONNECTION_ERROR = 0x02
    CHANNEL_ENDPOINT_CHANGED = 0x03

    # Mining Protocol (subset IDs used by many implementations)
    OPEN_STANDARD_MINING_CHANNEL = 0x10
    OPEN_STANDARD_MINING_CHANNEL_SUCCESS = 0x11
    OPEN_MINING_CHANNEL_ERROR = 0x12
    CLOSE_CHANNEL = 0x13
    NEW_MINING_JOB = 0x14
    SET_NEW_PREV_HASH = 0x15
    SUBMIT_SHARES_STANDARD = 0x16
    SUBMIT_SHARES_SUCCESS = 0x17
    SUBMIT_SHARES_ERROR = 0x18
    SET_TARGET = 0x19
    RECONNECT = 0x1A

    # Job Declaration Protocol
    ALLOCATE_MINING_JOB_TOKEN = 0x30
    ALLOCATE_MINING_JOB_TOKEN_SUCCESS = 0x31
    DECLARE_MINING_JOB = 0x32
    DECLARE_MINING_JOB_SUCCESS = 0x33
    DECLARE_MINING_JOB_ERROR = 0x34

    # Template Distribution Protocol
    COINBASE_OUTPUT_DATA_SIZE = 0x40
    NEW_TEMPLATE = 0x41
    REQUEST_TRANSACTION_DATA = 0x42
    REQUEST_TRANSACTION_DATA_SUCCESS = 0x43


@dataclass
class Sv2Frame:
    extension_type: int
    msg_type: int
    channel_id: int
    payload: bytes

    def encode(self) -> bytes:
        # Header (simple framing):
        # u16 extension_type | u8 msg_type | u32 channel_id | u32 payload_len
        header = struct.pack("!HBI I", self.extension_type, self.msg_type, self.channel_id, len(self.payload))
        return header + self.payload

    @staticmethod
    def decode(data: bytes) -> "Sv2Frame":
        if len(data) < 11:
            raise ValueError("Frame trop court")
        extension_type, msg_type, channel_id, payload_len = struct.unpack("!HBI I", data[:11])
        payload = data[11:11 + payload_len]
        if len(payload) != payload_len:
            raise ValueError("Payload incomplet")
        return Sv2Frame(extension_type, msg_type, channel_id, payload)


class Sv2Codec:
    """Codec payload JSON compact pour accélérer prototypage.

    Le framing est binaire SV2-like; le payload peut être remplacé par un codec
    binaire strict B016M quand une stack full-spec est branchée.
    """

    @staticmethod
    def encode_payload(obj: Dict[str, Any]) -> bytes:
        return json.dumps(obj, separators=(",", ":")).encode("utf-8")

    @staticmethod
    def decode_payload(payload: bytes) -> Dict[str, Any]:
        if not payload:
            return {}
        return json.loads(payload.decode("utf-8"))


# =====================
# État du mineur
# =====================

@dataclass
class MiningJob:
    job_id: int
    channel_id: int
    version: int
    nbits: int
    ntime: int
    prev_hash: bytes
    coinbase_prefix: bytes
    coinbase_suffix: bytes
    merkle_path: list[bytes]
    extranonce_size: int

    def build_header(self, merkle_root: bytes, nonce: int, ntime: Optional[int] = None) -> bytes:
        ts = self.ntime if ntime is None else ntime
        return (
            struct.pack("<I", self.version)
            + self.prev_hash[::-1]
            + merkle_root[::-1]
            + struct.pack("<I", ts)
            + struct.pack("<I", self.nbits)
            + struct.pack("<I", nonce)
        )


@dataclass
class MinerState:
    connected: bool = False
    authorized: bool = False
    channel_id: int = 0
    target: int = 0
    network_target: int = 0
    current_job: Optional[MiningJob] = None
    submitted: int = 0
    accepted: int = 0
    rejected: int = 0
    hashes_done: int = 0
    hashes_14_zero: int = 0
    start_time: float = field(default_factory=time.time)
    last_error: str = ""
    share_log: Deque[Dict[str, Any]] = field(default_factory=lambda: deque(maxlen=200))

    @property
    def hash_rate(self) -> float:
        elapsed = max(time.time() - self.start_time, 1e-6)
        return self.hashes_done / elapsed


class StratumV2Miner:
    def __init__(
        self,
        host: str,
        port: int,
        pubkey: str,
        worker_name: str,
        username: str,
        password: str,
        workers: int,
        api_port: int,
    ) -> None:
        self.host = host
        self.port = port
        self.pubkey = pubkey
        self.worker_name = worker_name
        self.username = username
        self.password = password
        self.workers = workers
        self.api_port = api_port

        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.state = MinerState()
        self.stop_event = asyncio.Event()
        self.work_q: asyncio.Queue[MiningJob] = asyncio.Queue()
        self.pending_handlers: Dict[int, Callable[[Dict[str, Any]], asyncio.Future[Any] | None]] = {}
        self.extranonce = secrets.token_bytes(8)
        self.analysis = {
            "missing_noise_handshake": True,
            "missing_coinbase_template_validation": True,
            "missing_pool_job_negotiation_fallback": True,
            "missing_persistent_share_store": True,
        }

    async def run(self) -> None:
        api_task = asyncio.create_task(self.run_api())
        net_task = asyncio.create_task(self.run_network_loop())
        workers = [asyncio.create_task(self.run_worker(i)) for i in range(self.workers)]
        try:
            await self.stop_event.wait()
        finally:
            for t in workers:
                t.cancel()
            net_task.cancel()
            api_task.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            await asyncio.gather(net_task, api_task, return_exceptions=True)

    async def run_network_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                logging.info("Connexion pool %s:%s", self.host, self.port)
                self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
                self.state.connected = True
                await self.setup_connection()
                await self.read_frames()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.state.last_error = str(exc)
                logging.exception("Erreur réseau: %s", exc)
                self.state.connected = False
                await asyncio.sleep(2)

    async def setup_connection(self) -> None:
        logging.debug("Analyse mineur: %s", json.dumps(self.analysis, ensure_ascii=False))
        payload = {
            "protocol": "mining",
            "min_version": 2,
            "max_version": 2,
            "flags": ["requires_standard_job"],
            "endpoint_host": self.host,
            "endpoint_port": self.port,
            "device": self.worker_name,
            "pubkey": self.pubkey,
        }
        await self.send(Sv2MessageType.SETUP_CONNECTION, 0, payload)
        await self.send(
            Sv2MessageType.OPEN_STANDARD_MINING_CHANNEL,
            0,
            {
                "request_id": secrets.randbits(32),
                "user_identity": self.username,
                "worker_name": self.worker_name,
                "password": self.password,
                "nominal_hashrate": 1_000_000_000,
                "max_target": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            },
        )

    async def read_frames(self) -> None:
        assert self.reader is not None
        while True:
            header = await self.reader.readexactly(11)
            extension_type, msg_type, channel_id, payload_len = struct.unpack("!HBI I", header)
            payload = await self.reader.readexactly(payload_len)
            frame = Sv2Frame(extension_type, msg_type, channel_id, payload)
            await self.handle_frame(frame)

    async def handle_frame(self, frame: Sv2Frame) -> None:
        data = Sv2Codec.decode_payload(frame.payload)
        msg_type = frame.msg_type
        logging.debug("Frame RX type=%s channel=%s payload=%s", msg_type, frame.channel_id, data)

        if msg_type == Sv2MessageType.SETUP_CONNECTION_SUCCESS:
            self.state.authorized = True
            logging.info("Setup OK")
        elif msg_type == Sv2MessageType.OPEN_STANDARD_MINING_CHANNEL_SUCCESS:
            self.state.channel_id = data.get("channel_id", 0)
            target_hex = data.get("target")
            if target_hex:
                self.state.target = int(target_hex, 16)
            logging.info("Canal ouvert id=%s", self.state.channel_id)
        elif msg_type == Sv2MessageType.SET_TARGET:
            self.state.target = int(data["maximum_target"], 16)
        elif msg_type == Sv2MessageType.SET_NEW_PREV_HASH:
            if self.state.current_job:
                self.state.current_job.prev_hash = bytes.fromhex(data["prev_hash"])
                self.state.current_job.ntime = data.get("min_ntime", int(time.time()))
                await self.work_q.put(self.state.current_job)
        elif msg_type == Sv2MessageType.NEW_MINING_JOB:
            job = MiningJob(
                job_id=data["job_id"],
                channel_id=frame.channel_id,
                version=data["version"],
                nbits=int(data["nbits"], 16),
                ntime=data.get("ntime", int(time.time())),
                prev_hash=bytes.fromhex(data["prev_hash"]),
                coinbase_prefix=bytes.fromhex(data["coinbase_prefix"]),
                coinbase_suffix=bytes.fromhex(data["coinbase_suffix"]),
                merkle_path=[bytes.fromhex(x) for x in data.get("merkle_path", [])],
                extranonce_size=data.get("extranonce_size", 8),
            )
            self.state.current_job = job
            if not self.state.target:
                self.state.target = compact_to_target(job.nbits)
            await self.work_q.put(job)
        elif msg_type == Sv2MessageType.SUBMIT_SHARES_SUCCESS:
            self.state.accepted += 1
        elif msg_type == Sv2MessageType.SUBMIT_SHARES_ERROR:
            self.state.rejected += 1
            self.state.last_error = data.get("error", "share rejetée")
        elif msg_type == Sv2MessageType.RECONNECT:
            self.host = data.get("new_host", self.host)
            self.port = data.get("new_port", self.port)
            logging.warning("Reconnect demandé vers %s:%s", self.host, self.port)
            if self.writer:
                self.writer.close()
                await self.writer.wait_closed()
        elif msg_type == Sv2MessageType.SETUP_CONNECTION_ERROR:
            self.state.last_error = data.get("error_code", "setup error")
            raise RuntimeError(f"Setup error: {self.state.last_error}")

    async def send(self, msg_type: int, channel_id: int, payload_obj: Dict[str, Any], extension_type: int = 0) -> None:
        if not self.writer:
            return
        logging.debug("Frame TX type=%s channel=%s payload=%s", msg_type, channel_id, payload_obj)
        payload = Sv2Codec.encode_payload(payload_obj)
        frame = Sv2Frame(extension_type=extension_type, msg_type=msg_type, channel_id=channel_id, payload=payload)
        self.writer.write(frame.encode())
        await self.writer.drain()

    def build_merkle_root(self, job: MiningJob, extranonce2: bytes) -> bytes:
        coinbase = job.coinbase_prefix + self.extranonce + extranonce2 + job.coinbase_suffix
        merkle = sha256d(coinbase)
        for node in job.merkle_path:
            merkle = sha256d(merkle + node)
        return merkle

    async def run_worker(self, wid: int) -> None:
        rng = secrets.SystemRandom()
        logging.info("Worker %s démarré", wid)
        while True:
            job = await self.work_q.get()
            logging.info("Worker %s job=%s channel=%s nbits=%s", wid, job.job_id, job.channel_id, hex(job.nbits))
            target = self.state.target or compact_to_target(job.nbits)
            extranonce2 = rng.getrandbits(job.extranonce_size * 8).to_bytes(job.extranonce_size, "big")
            merkle_root = self.build_merkle_root(job, extranonce2)
            ntime = max(job.ntime, int(time.time()))

            for _ in range(750_000):
                nonce = rng.getrandbits(32)
                header = job.build_header(merkle_root, nonce=nonce, ntime=ntime)
                h = sha256d(header)
                self.state.hashes_done += 1
                hash_be = h[::-1].hex()
                if hash_be.startswith("00000000000000"):
                    self.state.hashes_14_zero += 1
                    logging.info(
                        "HASH_14_ZERO worker=%s job=%s nonce=%s ntime=%s hash=%s",
                        wid,
                        job.job_id,
                        nonce,
                        ntime,
                        hash_be,
                    )
                if uint256_from_hash_le(h) <= target:
                    await self.submit_share(job, nonce, ntime, extranonce2, h)
                if self.state.hashes_done % 100000 == 0:
                    logging.info(
                        "Progress worker=%s total_hashes=%s hashrate=%.2fH/s found_14_zero=%s submitted=%s accepted=%s rejected=%s",
                        wid,
                        self.state.hashes_done,
                        self.state.hash_rate,
                        self.state.hashes_14_zero,
                        self.state.submitted,
                        self.state.accepted,
                        self.state.rejected,
                    )
            await asyncio.sleep(0)

    async def submit_share(self, job: MiningJob, nonce: int, ntime: int, extranonce2: bytes, share_hash: bytes) -> None:
        self.state.submitted += 1
        logging.info(
            "Share trouvée job=%s channel=%s nonce=%s ntime=%s hash=%s",
            job.job_id,
            job.channel_id,
            nonce,
            ntime,
            share_hash[::-1].hex(),
        )
        self.state.share_log.appendleft(
            {
                "job_id": job.job_id,
                "nonce": nonce,
                "ntime": ntime,
                "hash": share_hash[::-1].hex(),
                "ts": time.time(),
            }
        )
        await self.send(
            Sv2MessageType.SUBMIT_SHARES_STANDARD,
            job.channel_id,
            {
                "channel_id": job.channel_id,
                "sequence_number": self.state.submitted,
                "job_id": job.job_id,
                "nonce": nonce,
                "ntime": ntime,
                "version": job.version,
                "extranonce2": extranonce2.hex(),
            },
        )

    async def run_api(self) -> None:
        app = web.Application()
        app.router.add_get("/metrics", self.http_metrics)
        app.router.add_get("/state", self.http_state)
        app.router.add_post("/stop", self.http_stop)

        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "0.0.0.0", self.api_port)
        await site.start()
        logging.info("API HTTP démarrée sur :%s", self.api_port)

        try:
            while not self.stop_event.is_set():
                await asyncio.sleep(0.5)
        finally:
            await runner.cleanup()

    async def http_metrics(self, _: web.Request) -> web.Response:
        body = {
            "hashrate_hs": self.state.hash_rate,
            "hashes_done": self.state.hashes_done,
            "hashes_14_zero": self.state.hashes_14_zero,
            "submitted": self.state.submitted,
            "accepted": self.state.accepted,
            "rejected": self.state.rejected,
            "connected": self.state.connected,
            "authorized": self.state.authorized,
            "channel_id": self.state.channel_id,
        }
        return web.json_response(body)

    async def http_state(self, _: web.Request) -> web.Response:
        return web.json_response(dataclasses.asdict(self.state), dumps=lambda x: json.dumps(x, default=str))

    async def http_stop(self, _: web.Request) -> web.Response:
        self.stop_event.set()
        return web.json_response({"ok": True})


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Miner SHA256d StratumV2 asyncio")
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, default=3336)
    p.add_argument("--pubkey", default="")
    p.add_argument("--worker", default="python-miner")
    p.add_argument("--user", required=True, help="Identifiant pool (ex: wallet.worker)")
    p.add_argument("--password", default="x", help="Mot de passe pool")
    p.add_argument("--workers", type=int, default=2)
    p.add_argument("--api-port", type=int, default=8080)
    p.add_argument("--log-level", default="INFO")
    p.add_argument("--analysis", action="store_true", help="Affiche une analyse de complétude mineur et quitte")
    return p.parse_args()


async def amain() -> None:
    args = parse_args()
    logging.basicConfig(level=getattr(logging, args.log_level.upper(), logging.INFO), format="%(asctime)s %(levelname)s %(message)s")
    miner = StratumV2Miner(
        args.host,
        args.port,
        args.pubkey,
        args.worker,
        args.user,
        args.password,
        args.workers,
        args.api_port,
    )

    if args.analysis:
        print("Analyse de complétude du miner SHA256d/SV2:")
        for k, v in miner.analysis.items():
            print(f"- {k}: {'MANQUANT' if v else 'OK'}")
        print("- hash_14_zero_tracking: OK")
        print("- structured_verbose_logs: OK")
        return

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, miner.stop_event.set)

    await miner.run()


if __name__ == "__main__":
    asyncio.run(amain())
