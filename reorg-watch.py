#!/usr/bin/env python3
# Copyright (c) 2026 Jason Sopko
# Distributed under the MIT software license, see the accompanying file LICENSE.
"""Watch a Bitcoin Knots node for chain reorganizations and say who mined what.

Each run (cron, once a minute):
  - reads the active chain from the node's REST interface (rest=1; no auth)
  - compares it with the height->hash window saved by the previous run
  - on a reorg, fetches the disconnected blocks and their replacements and
    attributes each to a pool by coinbase payout address, then by coinbase
    tag, using Kilombino's pools-v2.json (cached 6 h)
  - cross-checks the node's tip against a public explorer so a node that is
    partitioned, stalled, or fed a private fork shows up too
  - appends events to events.jsonl and to a publishable reorg-log.md, and
    runs --notify CMD for anything at or above --alert-depth
  - keeps an index of every coinbase output since the fork and watches each
    new block for spends of them: which pool moved how much of its rewards,
    payout-shaped or sweep-shaped, and whether one wallet is spending rewards
    mined under two different pool names (a split identity)
  - with --html, writes a self-contained status page (tip, explorer
    agreement, pool shares for the last 24 h by hour, reward flow, recent
    events) to serve as a static file

Everything comes from the node's REST interface. No electrs, no address
index, no RPC credentials.

Prints nothing unless something happened.

Usage: reorg-watch.py [--init] [--report] [--state DIR] [--rest URL]
                      [--explorer URL] [--notify CMD] [--alert-depth N]
                      [--keep N] [--floor H] [--html FILE] [--no-rewards]
                      [--sweep-btc N] [--maturity S:E:R[:T]] [--verbose]
  --init          seed the window from the node without logging history
  --report        print the current state and recent events, then exit
  --state DIR     state directory (default ~/.reorg-watch)
  --rest URL      Knots REST base (default http://127.0.0.1:8332/rest)
  --explorer URL  explorer base (default https://mempool.guide); "" disables
  --notify CMD    shell command; alert text arrives on stdin and in $REORG_MSG
  --alert-depth N reorg depth that counts as an alert (default 2; depth 1 is
                  a normal tie and is only logged)
  --keep N        heights kept in the window (default 400)
  --floor H       never seed below this height (default 961640, the mainnet
                  BLAKE2b fork block; use 150308 on testnet4)
  --html FILE     write the status page here after every run
  --no-rewards    skip the reward-flow index (saves the one-time backfill)
  --sweep-btc N   log a reward movement of at least N BTC into one or two
                  outputs as an event (default 10; 0 disables)
  --tz ZONE       time zone for the status page as rendered by the server,
                  e.g. America/New_York; browsers with JavaScript re-render
                  every time in the viewer's own zone (default UTC; logs and
                  JSON files always use UTC)
  --maturity S:E:R[:T]  regtest only: the coinbase maturity schedule given to
                  -testcoinbasematuritylong (and -testcoinbasematuritylongexpiry),
                  in place of the mainnet Knots 29.4.3 schedule

Files in the state dir: state.json, rewards.json, events.jsonl,
reorg-log.md, pools-v2.json (cache), lock.
"""
import argparse
import fcntl
import math
import hashlib
import html
import json
import os
import re
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

DEFAULT_FLOOR = 961640  # mainnet BLAKE2b fork block; nothing reorganizes across it
POOLS_URL = "https://raw.githubusercontent.com/Kilombino/mempool-bip110/main/pools-v2.json"
POOLS_REPO = "https://github.com/Kilombino/mempool-bip110"
UA = "reorg-watch/1.1 (Bitcoin Knots node monitor)"
REPO_URL = "https://github.com/jasonsopko/reorg-watch"
NODE_REPO = "https://github.com/jasonsopko/knots-datum-node"
PLUMB_URL = "https://github.com/plumb-node/plumb"
# Block pages, by height, for the chain this node follows. A block that lost a race has no
# page there, or on the explorer, so it is not linked.
BLOCK_PAGES, BLOCK_PAGES_NAME = "https://cesspool.lol", "cesspool.lol"
# Early warnings for hashrate concentration. Each fires once per window per pool.
SHARE_ALERT = 0.45        # one pool's share of the last 6 hours
SHARE_MIN_BLOCKS = 40     # and at least this many blocks in those 6 hours
RATE_LOW, RATE_HIGH = 0.65, 1.5   # blocks in 6 h against the prior day's pace
ORPHAN_WINS = 3           # depth-1 reorgs one pool won against others in 24 h
# A pool can hide its size by giving each miner its own gateway and payout address: every
# block then looks like a different solo miner and no pool's share moves. The blocks that no
# pool name claims are the only place that shows. Since the fork that share has run near 11%
# of blocks with a 24 h peak of 27.5% (2026-09-13), so 30% is above anything seen so far.
UNATTRIBUTED_ALERT = 0.30      # solo, unknown and category labels' share of the last 24 h
UNATTRIBUTED_MIN_BLOCKS = 60   # and at least this many blocks in those 24 h
# One wallet's part of all block reward in the last 24 h, for a wallet that holds the own
# address of two or more labels; a wallet behind one label is left to the pool share check
# above, which counts that label's blocks. Replayed from the fork to 2026-11-27, the largest
# such wallet peaked at 30.3% of the reward of a 24 h window (2026-09-27), so a third is
# above anything seen.
WALLET_SHARE_ALERT = 1 / 3
BRANCH_ALERT_LEN = 3      # a competing branch at least this long...
BRANCH_ALERT_GAP = 2      # ...whose tip is within this many blocks of ours, or above it
AHEAD_NOTE = 2            # crawled peers this many blocks past our tip get a note on the page
MAJORITY_LEAD = 3         # an outside chain on a block this node refused, this far past our tip
MATURITY_RETRIES = 30     # runs that retry a refused tip's maturity check after a failed node call
NOW = time.time()


class Maturity:
    """Coinbase maturity as Knots 29.4.3 checks it: Consensus::CheckTxInputs and
    CoinbaseMaturityLongEndHeight in src/consensus/tx_verify.cpp, with the mainnet values from
    src/kernel/chainparams.cpp at v29.4.3.knots20260508. A spend must pass both rules:
      historical, kept from 29.4.2: while the spend is below 979920, a coinbase from 973440 on
        needs 979920 - 973440 = 6480 blocks (about 45 days)
      rolling, new in 29.4.3: from spend height 979919, a coinbase from 979919 on needs 25920
        blocks (180 days), unless the block before it has a median time past at or after the
        RDTS expiry (2027-09-01 00:00 UTC); such a coinbase needs 100
    Every other coinbase needs 100. Knots 29.4.2 has only the historical rule, ending at 979920.
    regtest() builds the schedule -testcoinbasematuritylong[expiry] sets, with no historical rule."""

    def __init__(self, start=979919, enforce=979919, depth=180 * 144, release=None, expiry=1819756800,
                 historical=(973440, 979920)):
        self.start, self.enforce, self.depth = start, enforce, depth
        self.release = release        # None: enforced until expiry (CoinbaseMaturityLongUntilRdts)
        self.expiry = expiry          # None: height-bounded, no expiry
        self.historical = historical  # (start, release) of the 29.4.2 rule, or None
        # The first spend height where 29.4.3 can refuse what 29.4.2 accepts: a coinbase from
        # the start height at depth 100, once the historical rule has ended.
        self.first_split = max(start + 100, enforce, historical[1] if historical else 0)

    @classmethod
    def regtest(cls, arg):
        """START:ENFORCE:RELEASE[:EXPIRY], the values of -testcoinbasematuritylong and
        -testcoinbasematuritylongexpiry. With an expiry, RELEASE - START is the rolling depth and
        RELEASE does not end enforcement, as in src/kernel/chainparams.cpp."""
        v = [int(x) for x in arg.split(":")]
        if len(v) not in (3, 4) or not v[0] < v[2] or v[2] - v[0] <= 100:
            raise ValueError(f"bad maturity schedule {arg!r}")
        return cls(v[0], v[1], v[2] - v[0], None if len(v) == 4 else v[2], v[3] if len(v) == 4 else None, None)

    def covered(self, parent_mtp):
        """Whether the rolling rule covers a coinbase whose block's parent has this median time past."""
        return self.expiry is None or parent_mtp < self.expiry

    def need(self, coin_h, spend_h, covered=True):
        """Blocks a coinbase mined at coin_h must wait before a block at spend_h may spend it."""
        n = 100
        if self.historical and self.historical[0] <= spend_h < self.historical[1] and coin_h >= self.historical[0]:
            n = self.historical[1] - self.historical[0]
        if (spend_h >= self.enforce and (self.release is None or spend_h < self.release)
                and coin_h >= self.start and covered):
            n = max(n, self.depth)
        return n

    def need_2942(self, coin_h, spend_h):
        """The same under Knots 29.4.2: the historical rule only."""
        hs = self.historical
        return hs[1] - hs[0] if hs and hs[0] <= spend_h < hs[1] and coin_h >= hs[0] else 100

    def spendable_from(self, coin_h, covered=True):
        """First height at which the coinbase mined at coin_h can be spent. need() only changes at
        the rule boundaries, so the answer is one of these candidates."""
        hs = self.historical or (coin_h, coin_h)
        cands = {coin_h + 100, coin_h + self.depth, coin_h + hs[1] - hs[0], hs[0], hs[1], self.enforce,
                 self.release or coin_h}
        return min(s for s in cands if s >= coin_h + 100 and s - coin_h >= self.need(coin_h, s, covered))


MATURITY = Maturity()


def ts(t=None):
    return time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(NOW if t is None else t))


def mature_at(h, t=None):
    """First height at which the coinbase mined at height h, header time t, can be spent. The
    rule keys on the parent block's median time past; the block's own time stands in for it.
    The two usually differ by about an hour, so only rewards mined near the expiry can land on
    the wrong side, and only on the page."""
    return MATURITY.spendable_from(h, t is None or MATURITY.covered(t))


PAGE_TZ = ZoneInfo("UTC")


def tsz(t=None, fmt="%Y-%m-%d %H:%M:%S %Z"):
    """Page-facing time in the --tz zone; logs and JSON stay UTC."""
    return datetime.fromtimestamp(NOW if t is None else t, PAGE_TZ).strftime(fmt)


def tt(t, fmt="full"):
    """Server-rendered time (in --tz) wrapped so the page script can show it in the viewer's zone.
    fmt: full = Y-m-d H:M:S zone, minute = Y-m-d H:M, clock = H:M:S, short = m-d H:M, hour = H:00."""
    if fmt == "ago":
        secs = max(0, int(NOW) - int(t))
        txt = f"{secs}s" if secs < 60 else (f"{secs // 60}m" if secs < 3600 else (f"{secs // 3600}h" if secs < 86400 else f"{secs // 86400}d"))
        return f'<time data-epoch="{int(t)}" data-fmt="ago">{txt}</time>'
    py = {"full": "%Y-%m-%d %H:%M:%S %Z", "minute": "%Y-%m-%d %H:%M", "clock": "%H:%M:%S", "short": "%m-%d %H:%M", "hour": "%H:%M"}[fmt]
    return f'<time data-epoch="{int(t)}" data-fmt="{fmt}">{html.escape(tsz(t, py))}</time>'


def hour_floor(t):
    d = datetime.fromtimestamp(t, PAGE_TZ).replace(minute=0, second=0, microsecond=0)
    return int(d.timestamp())


def http_get(url, timeout=10, retries=2):
    last = None
    for _ in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise
            last = e
        except Exception as e:  # noqa: BLE001 - any transport error is retried
            last = e
        time.sleep(1)
    raise last


class Rest:
    def __init__(self, base):
        self.base = base.rstrip("/")

    def json(self, path):
        return json.loads(http_get(f"{self.base}/{path}"))

    def chaininfo(self):
        return self.json("chaininfo.json")

    def hash_at(self, height):
        return self.json(f"blockhashbyheight/{height}.json")["blockhash"]

    def headers(self, start_hash, count):
        """Headers ascending from start_hash inclusive; REST caps count at 2000."""
        out = []
        h = start_hash
        while count > 0:
            batch = self.json(f"headers/{min(count, 2000)}/{h}.json")
            if not batch:
                break
            out.extend(batch)
            count -= len(batch)
            if count > 0:
                nxt = self.json(f"blockhashbyheight/{batch[-1]['height'] + 1}.json")
                h = nxt["blockhash"]
        return out

    def _maybe(self, path):
        try:
            return self.json(path)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise

    def block(self, blockhash):
        return self._maybe(f"block/{blockhash}.json")

    def block_notx(self, blockhash):
        return self._maybe(f"block/notxdetails/{blockhash}.json")

    def tx(self, txid):
        return self._maybe(f"tx/{txid}.json")

    def block_raw(self, blockhash):
        return http_get(f"{self.base}/block/{blockhash}.bin", timeout=30)


def pool_entries(lst):
    """(name, addresses, tags) for each entry of the pools list with a string name. The list is
    written for mempool's pools parser, which reads a null addresses or tags as [] and takes items
    of any type. Read raw, a null field, a nonzero number as a tag or a list as an address raises
    TypeError, and "tags": "ab" gives the tags "a" and "b". So here an entry without a string name
    is skipped, a string field reads as a list of that one string, any other field that is not a
    list reads as [], and an item that is not a non-empty string is dropped."""
    out = []
    for e in lst if isinstance(lst, list) else []:
        if not isinstance(e, dict) or not isinstance(e.get("name"), str):
            continue
        fields = []
        for k in ("addresses", "tags"):
            v = e.get(k)
            v = [v] if isinstance(v, str) else v
            fields.append([x for x in v if isinstance(x, str) and x] if isinstance(v, list) else [])
        out.append((e["name"], *fields))
    return out


class Pools:
    def __init__(self, cache, verbose=False):
        self.by_addr = {}
        # Every name an address is listed under. The list sometimes files one
        # address under two entries (OmegaPool's payout outputs also sit in
        # "Nutty", a miner who mines through OmegaPool with his own secondary
        # tag); by_addr keeps only the last, which hid OmegaPool from the
        # tag-plus-payout rule below.
        self.names_by_addr = {}
        self.tags = []
        stale = not os.path.exists(cache) or NOW - os.path.getmtime(cache) > 6 * 3600
        if stale:
            try:
                data = http_get(POOLS_URL, timeout=15)
                # Strict UTF-8 first: json.loads on bytes guesses UTF-16 or a BOM and passes
                # encoded surrogates, and a cache the load below cannot read stops every run.
                lst = json.loads(data.decode("utf-8"))
                if not isinstance(lst, list) or not all(isinstance(e, dict) and isinstance(e.get("name"), str) for e in lst):
                    raise ValueError("pools list is not a list of entries with a name")
                # An empty list, or one with no usable address or tag, names every new block Unknown.
                if not any(addrs or tags for _, addrs, tags in pool_entries(lst)):
                    raise ValueError("pools list has no usable address or tag")
                with open(cache + ".tmp", "wb") as f:
                    f.write(data)
                os.replace(cache + ".tmp", cache)
            except Exception as e:  # noqa: BLE001
                if verbose:
                    print(f"{ts()} pools list refresh failed: {e}")
                if os.path.exists(cache):
                    os.utime(cache)  # back off for another 6 h
        if os.path.exists(cache):
            with open(cache) as f:
                for name, addrs, tags in pool_entries(json.load(f)):
                    for a in addrs:
                        self.by_addr[a] = name
                        self.names_by_addr.setdefault(a, set()).add(name)
                    for t in tags:
                        self.tags.append((t, name))
            self.tags.sort(key=lambda x: -len(x[0]))

    def identify(self, addrs, tag):
        hits = [n for t, n in self.tags if t in tag]  # longest tag first
        paid = [self.by_addr[a] for a in addrs if a in self.by_addr]
        paid_any = set().union(*(self.names_by_addr.get(a, ()) for a in addrs))
        # A pool that signs the coinbase and is paid in it built the block.
        # Lazarus pays its miners in the coinbase, so a listed solo miner is
        # often the first payout there; the tag plus the pool's own output
        # outrank a payee.
        for n in hits:
            if n in paid_any:
                return n
        # A coinbase paying three or more outputs is a pool paying its miners
        # (CONVOY since 973395 pays each miner in the block and keeps little
        # or nothing itself). The payees are miners, so a pool tag names the
        # builder better than any of them. When several tags match, the one
        # earliest in the coinbase is the pool's; a miner's secondary tag
        # comes after it. "DATUM" alone names the software, not a pool, so it
        # never wins here.
        # At the same position the longer, more specific tag wins.
        pool_tags = [(tag.find(t), -len(t), n) for t, n in self.tags if t in tag and t.lower() != "datum"]
        if pool_tags and len(addrs) >= 3:
            return min(pool_tags)[2]
        by_tag = hits[0] if hits else None
        for n in paid:
            # Kilombino autotags address-only solo miners as "Solo <prefix>";
            # a real pool tag on the same block is the better name.
            if n.startswith("Solo ") and by_tag:
                return by_tag
            return n
        if by_tag:
            return by_tag
        return "Unknown (" + (addrs[0][:12] if addrs else "no address") + ")"


def coinbase_tag(sig_hex):
    runs, cur = [], b""
    for c in bytes.fromhex(sig_hex or ""):
        if 32 <= c < 127:
            cur += bytes([c])
        else:
            if len(cur) >= 4:
                runs.append(cur.decode())
            cur = b""
    if len(cur) >= 4:
        runs.append(cur.decode())
    return "/".join(runs)


def describe_block(rest, pools, height, blockhash):
    b = rest.block_notx(blockhash)
    cb = rest.tx(b["tx"][0]) if b else None
    if b and cb is None:  # stale block: its coinbase is not in the tx index
        full = rest.block(blockhash)
        cb = full["tx"][0] if full else None
    if b is None or cb is None:
        return {"height": height, "hash": blockhash, "pool": "unknown (no block data)",
                "ntx": None, "time": None, "weight": None, "addresses": [], "tag": ""}
    tag = coinbase_tag(cb["vin"][0].get("coinbase", ""))
    addrs = [v["scriptPubKey"]["address"] for v in cb["vout"]
             if v["scriptPubKey"].get("address") and v.get("value", 0) > 0]
    return {"height": height, "hash": blockhash, "pool": pools.identify(addrs, tag),
            "ntx": b["nTx"], "time": b["time"], "weight": b.get("weight"), "addresses": addrs, "tag": tag}


def remember(st, d):
    """Keep the per-block facts the status page needs."""
    st.setdefault("blocks", {})[str(d["height"])] = {"pool": d["pool"], "ntx": d["ntx"], "time": d["time"], "weight": d["weight"]}


# ---------------------------------------------------------------------------
# Address encoding (for naming coinbase outputs parsed from raw blocks)

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def b58check(payload):
    raw = payload + sha256d(payload)[:4]
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def bech32_encode(hrp, witver, prog):
    def polymod(values):
        gen = (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)
        chk = 1
        for v in values:
            b = chk >> 25
            chk = ((chk & 0x1ffffff) << 5) ^ v
            for i in range(5):
                chk ^= gen[i] if (b >> i) & 1 else 0
        return chk
    acc, bits, data = 0, 0, [witver]
    for byte in prog:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append((acc >> bits) & 31)
    if bits:
        data.append((acc << (5 - bits)) & 31)
    expand = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    const = 1 if witver == 0 else 0x2bc830a3
    pm = polymod(expand + data + [0] * 6) ^ const
    return hrp + "1" + "".join(BECH[d] for d in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


def spk_to_address(spk, hrp="bc"):
    if len(spk) == 25 and spk[:3] == b"\x76\xa9\x14" and spk[-2:] == b"\x88\xac":
        return b58check(b"\x00" + spk[3:23])
    if len(spk) == 23 and spk[:2] == b"\xa9\x14" and spk[-1] == 0x87:
        return b58check(b"\x05" + spk[2:22])
    if 4 <= len(spk) <= 42 and (spk[0] == 0 or 0x51 <= spk[0] <= 0x60) and spk[1] == len(spk) - 2 and 2 <= spk[1] <= 40:
        return bech32_encode(hrp, 0 if spk[0] == 0 else spk[0] - 0x50, spk[2:])
    return None


# ---------------------------------------------------------------------------
# Raw block parsing. Version bit 31 marks the 164-byte BLAKE2b header; txids
# stay SHA256d of the non-witness serialization.

def varint(b, i):
    v = b[i]
    if v < 0xfd:
        return v, i + 1
    if v == 0xfd:
        return struct.unpack_from("<H", b, i + 1)[0], i + 3
    if v == 0xfe:
        return struct.unpack_from("<I", b, i + 1)[0], i + 5
    return struct.unpack_from("<Q", b, i + 1)[0], i + 9


def parse_tx(b, i):
    ver = b[i:i + 4]
    i += 4
    segwit = b[i] == 0 and b[i + 1] == 1
    if segwit:
        i += 2
    body = i
    nin, i = varint(b, i)
    vins, sig0 = [], b""
    for k in range(nin):
        prev = b[i:i + 32][::-1].hex()
        n = struct.unpack_from("<I", b, i + 32)[0]
        i += 36
        sl, i = varint(b, i)
        if k == 0:
            sig0 = b[i:i + sl]
        i += sl + 4
        vins.append((prev, n))
    nout, i = varint(b, i)
    vouts = []
    for _ in range(nout):
        val = struct.unpack_from("<q", b, i)[0]
        i += 8
        sl, i = varint(b, i)
        vouts.append((val, b[i:i + sl]))
        i += sl
    end = i
    if segwit:
        for _ in range(nin):
            nw, i = varint(b, i)
            for _ in range(nw):
                wl, i = varint(b, i)
                i += wl
    lock = b[i:i + 4]
    i += 4
    txid = sha256d(ver + b[body:end] + lock)[::-1].hex()
    return {"txid": txid, "vin": vins, "vout": vouts, "coinbase": nin == 1 and vins[0][0] == "00" * 32, "sig": sig0}, i


def parse_header(raw):
    """Header fields that say how the block was mined. v2 layout after the 80 classic bytes:
    nonce2(4) nonce3(4) extranonce(16) time_offset(4) txcount(2) flags(1) xor_clear_bits(1) xor_key(16) height(4) mm_rhs(32)."""
    version, = struct.unpack_from("<I", raw, 0)
    h = {"v2": bool(version & 0x80000000), "time": struct.unpack_from("<I", raw, 68)[0], "nonce": struct.unpack_from("<I", raw, 76)[0]}
    if not h["v2"]:
        return h
    nonce2, nonce3 = struct.unpack_from("<II", raw, 80)
    time_offset, txcount, flags, xor_clear = struct.unpack_from("<IHBB", raw, 104)
    xor_key = raw[112:128]
    h.update({"nonce2": nonce2, "nonce3": nonce3, "toff": time_offset, "flags": flags, "xor": any(xor_key),
              "n3": "time" if nonce3 == h["time"] else ("zero" if nonce3 == 0 else "other"),
              "tof": "time" if time_offset and abs(time_offset - h["time"]) < 2 * 86400 else ("value" if time_offset else None)})
    return h


def parse_block(raw, with_header=False):
    version = struct.unpack_from("<I", raw, 0)[0]
    i = 164 if version & 0x80000000 else 80
    ntx, i = varint(raw, i)
    txs = []
    for _ in range(ntx):
        tx, i = parse_tx(raw, i)
        txs.append(tx)
    return (txs, parse_header(raw)) if with_header else txs



def script_pushes(sig):
    out, i = [], 0
    while i < len(sig):
        op = sig[i]
        i += 1
        if 1 <= op <= 75:
            out.append(sig[i:i + op])
            i += op
        elif op == 76 and i < len(sig):
            n = sig[i]
            out.append(sig[i + 1:i + 1 + n])
            i += 1 + n
        else:
            out.append(None)  # a non-push opcode; unusual in a coinbase
    return out


def classify_coinbase(sig, vouts):
    """Who built the template, from the coinbase layout the DATUM gateway writes:
    height push, one tag push (primary [0x0F secondary] 0x00), a unique-id push of 3 bytes when the
    gateway runs standalone or 7+ bytes when a DATUM pool is upstream, then a 14-byte extranonce
    push (or an OP_RETURN carrying it). Returns (class, primary_tag, secondary_tag).
      D = DATUM pool: the miner's own gateway and node built the block
      G = standalone gateway: the payout address owner's node built it (a pool, or a solo miner)
      O = something else"""
    p = script_pushes(sig)
    primary = secondary = ""
    if len(p) >= 2 and p[1] is not None and p[1] and p[1][-1] == 0:
        parts = p[1].rstrip(b"\x00").split(b"\x0f")
        primary = parts[0].decode("latin1")
        secondary = parts[1].decode("latin1") if len(parts) > 1 else ""
        uid = len(p[2]) if len(p) >= 3 and p[2] is not None else 0
        en = (len(p) >= 4 and p[-1] is not None and len(p[-1]) == 14) or any(len(spk) == 16 and spk[:2] == b"\x6a\x0e" for _, spk in vouts)
        if uid >= 7 and en:
            return "D", primary, secondary
        if uid == 3 and en:
            return "G", primary, secondary
    return "O", primary, secondary


CLASS_NAMES = {"D": "DATUM pool", "G": "Gateway, stratum v1", "O": "Other software"}


def describe_header(hd):
    """Short text for the page: ASIC profile, time-rolling flag, offset, Sia time slot, xor."""
    if not hd:
        return "-"
    parts = [f"profile {hd.get('flags', 0) & 3}"]
    if hd.get("flags", 0) & 4:
        parts.append("time roll allowed")
    if hd.get("tof") == "time":
        parts.append("time in offset field")
    elif hd.get("toff"):
        parts.append(f"offset {hd['toff']}")
    parts.append({"time": "time in slot 3", "zero": "slot 3 empty", "other": "slot 3 other"}.get(hd.get("n3"), "?"))
    if hd.get("xor"):
        parts.append("xor key")
    return ", ".join(parts)


def subsidy(height):
    return 5000000000 >> (height // 210000)


# ---------------------------------------------------------------------------
# Reward flow: every coinbase output since the fork, and every spend of one.

def named(label):
    return not (label.startswith("Solo ") or label.lower().startswith("unknown") or label.lower().startswith("solo"))


def recent_shape(coinbases):
    """Median value-bearing outputs, and the percent of all value to the single most-paid
    script, over the coinbases given (a label's most recent ones)."""
    nouts = sorted(sum(1 for o in c["outs"].values() if o[1] > 0) for c in coinbases)
    by_spk, total = {}, 0
    for c in coinbases:
        for spk, v in c["outs"].values():
            by_spk[spk] = by_spk.get(spk, 0) + v
            total += v
    med = nouts[len(nouts) // 2] if nouts else None
    dom = 100 * max(by_spk.values()) / total if total and by_spk else None
    return med, dom


def survey_own_addresses(sd):
    """Label to the set of addresses the pool survey records as that pool's own (its fee
    address, say), from pool-survey.json; empty without it."""
    try:
        sv = json.load(open(os.path.join(sd, "pool-survey.json")))
    except Exception:
        return {}
    return {r["label"]: set(r.get("own_addresses") or []) for r in sv.get("pools", []) if r.get("label")}


def own_share(coinbases, own_addrs):
    """(largest recipient is one of own_addrs, percent of value to own_addrs) over the coinbases
    given, or None when the pool has no known addresses."""
    if not own_addrs:
        return None
    by_spk, total = {}, 0
    for c in coinbases:
        for spk, v in c["outs"].values():
            by_spk[spk] = by_spk.get(spk, 0) + v
            total += v
    if not total:
        return None
    top = max(by_spk, key=by_spk.get)
    own = sum(v for spk, v in by_spk.items() if spk_to_address(bytes.fromhex(spk)) in own_addrs)
    return spk_to_address(bytes.fromhex(top)) in own_addrs, 100 * own / total


def own_from_survey(oc):
    """The same pair from the survey's on-chain facts, or None."""
    if not oc or not oc.get("own_known"):
        return None
    return bool(oc.get("dominant_is_own")), oc.get("own_pct") or 0


def payout_class(med, dom, kind, own=None):
    """One reading of how the reward leaves a label's coinbases, shared by every table on the
    page and by pools.json so they cannot disagree. med is the median number of value-bearing
    outputs, dom the percentage of all value paid to the single most-paid script, kind the
    survey's kind for the label (pool, individual, marketplace, category) or None when the
    label is not in the survey. own is (largest recipient is the pool's own address, percent
    to the pool's own addresses) when the survey knows the pool's addresses, else None.
    Returns (key, short text, one-sentence detail)."""
    if med is None:
        return "none", "no blocks attributed", "No coinbase of this label is in the index."
    outs = f"{med} output{'s' if med != 1 else ''} per block"
    top = f"{dom:.0f}% of all value to the single most-paid address" if dom is not None else "most-paid address not measured"
    if med >= 3:
        return ("coinbase", f"paid to miners in the coinbase, median {med} outputs",
                f"Median {med} value-bearing outputs per block: the miners' shares are in the block itself, {top}.")
    if dom is not None and dom < 50:
        return ("finder", "paid to the finder in the coinbase",
                f"{outs}, but to a different address from block to block ({top}), so whoever found the block was paid in it.")
    if kind == "pool" and own is not None and not own[0]:
        return ("elsewhere", "paid in the coinbase to one address, not the pool's",
                f"{outs}, {top}. That address is not one of the pool's known addresses; the pool's own address takes "
                f"{own[1]:.0f}%, usually its fee. Whose address it is cannot be read from the chain.")
    if kind == "pool":
        return ("held", "held by the pool, paid later",
                f"{outs}, {top}: the pool receives every reward and pays miners afterwards from its balance. Earlier versions of this page called this pool custody.")
    if kind == "marketplace":
        return ("held", "held by the marketplace, paid later",
                f"{outs}, {top}: the marketplace receives every reward and pays its sellers afterwards.")
    if kind == "individual":
        return ("own", "solo, to the miner's own address",
                f"{outs}, {top}: one miner paying themselves, so there is nobody to pay later.")
    if kind == "category":
        return ("one", "all to one address",
                f"{outs}, {top}. This label covers many independent miners, so one address taking most of the value is unexpected.")
    return ("one", "all to one address",
            f"{outs}, {top}. Whether that address belongs to a pool that pays miners later or to a solo miner cannot be read from the chain, and this label is not in the pool survey.")


def survey_kinds(sd):
    """Label to kind (pool, individual, marketplace, category) from pool-survey.json; empty without it."""
    try:
        sv = json.load(open(os.path.join(sd, "pool-survey.json")))
    except Exception:
        return {}
    return {r["label"]: r.get("kind", "pool") for r in sv.get("pools", []) if r.get("label")}


def unattributed(label, kinds):
    """A label that names nobody: an address prefix (Solo bc1q...), the fallback for an
    address the pools list does not know (Unknown (...)), or a survey category that covers
    many independent miners (DATUM miners)."""
    return label.startswith("Solo ") or label.startswith("Unknown (") or kinds.get(label) == "category"


def canary_scripts(sd):
    """Hex scriptPubKeys of our canary miners, from canaries.json in the state directory."""
    try:
        return {(k.get("address_spk") or "").lower() for k in json.load(open(os.path.join(sd, "canaries.json")))} - {""}
    except Exception:
        return set()


class Rewards:
    def __init__(self, sd):
        self.canary_spks = canary_scripts(sd)
        self.path = os.path.join(sd, "rewards.json")
        self.d = {"version": 7, "scanned_to": None, "coinbases": {}, "spends": [], "overlaps": []}
        if os.path.exists(self.path):
            with open(self.path) as f:
                old = json.load(f)
            if old.get("version", 1) >= 7:
                self.d = old
            else:
                print(f"{ts()} reward index format or attribution rule changed; rebuilding", flush=True)
        self.dropped = set()  # spend txids removed by a rollback this run; not re-announced

    def save(self):
        with open(self.path + ".tmp", "w") as f:
            json.dump(self.d, f, separators=(",", ":"))
        os.replace(self.path + ".tmp", self.path)

    def rollback(self, height):
        cbs = self.d["coinbases"]
        for txid in [t for t, c in cbs.items() if c["h"] > height]:
            del cbs[txid]
        self.dropped = {x["txid"] for x in self.d["spends"] if x["h"] > height}
        self.d["spends"] = [x for x in self.d["spends"] if x["h"] <= height]
        for c in cbs.values():
            for n in [n for n, t in c.get("spent", {}).items() if t in self.dropped]:
                del c["spent"][n]
        self.d["scanned_to"] = height

    def process_block(self, rest, pools, height, blockhash, t, label=None):
        cbs = self.d["coinbases"]
        txs, hdr = parse_block(rest.block_raw(blockhash), with_header=True)
        for tx in txs:
            if tx["coinbase"]:
                outs = {str(n): [spk.hex(), val] for n, (val, spk) in enumerate(tx["vout"]) if val > 0}
                if label is None:
                    addrs = [a for a in (spk_to_address(bytes.fromhex(o[0])) for o in outs.values()) if a]
                    label = pools.identify(addrs, coinbase_tag(tx["sig"].hex()))
                cls, primary, secondary = classify_coinbase(tx["sig"], tx["vout"])
                cbs[tx["txid"]] = {"h": height, "t": t, "label": label, "outs": outs, "cls": cls,
                                   "tags": [primary, secondary], "ntx": len(txs),
                                   "hdr": {k: hdr.get(k) for k in ("flags", "toff", "n3", "xor", "tof") if k in hdr}}
                continue
            hit = [(p, n) for p, n in tx["vin"] if p in cbs and str(n) in cbs[p]["outs"]]
            if not hit:
                continue
            ins, labels, cb_sats = [], {}, 0
            for p, n in tx["vin"]:
                if p in cbs and str(n) in cbs[p]["outs"]:
                    spk, sats = cbs[p]["outs"][str(n)]
                    cbs[p].setdefault("spent", {})[str(n)] = tx["txid"]
                    ins.append(spk_to_address(bytes.fromhex(spk)) or spk)
                    labels[cbs[p]["label"]] = labels.get(cbs[p]["label"], 0) + sats
                    cb_sats += sats
                else:
                    prev = rest.tx(p)
                    a = prev["vout"][n]["scriptPubKey"].get("address") if prev else None
                    ins.append(a or f"prefork:{p[:12]}")
            outs = sorted((v for v, _ in tx["vout"] if v > 0), reverse=True)
            kind = "payout" if len(outs) >= 3 else ("sweep" if len(hit) >= 2 else "transfer")
            rec = {"h": height, "t": t, "txid": tx["txid"], "n_cb": len(hit), "cb_sats": cb_sats,
                   "labels": labels, "ins": sorted(set(ins)), "n_in": len(tx["vin"]),
                   "n_out": len(outs), "out_max": outs[0] if outs else 0, "kind": kind}
            # Only our own canary scripts are kept per spend, so the index stays small.
            hits = sorted({spk.hex() for v, spk in tx["vout"] if v > 0 and spk.hex() in self.canary_spks})
            if hits:
                rec["hits"] = hits
            self.d["spends"].append(rec)
        self.d["scanned_to"] = height

    def index_spent_outputs(self, rest, verbose):
        """Mark which coinbase outputs each indexed spend consumed, for an index built before
        outputs carried their own spent marks. Totals then follow a coinbase's current label, so
        relabeling a block moves its spends with it. Runs once; one REST lookup per spend."""
        cbs = self.d["coinbases"]
        for x in self.d["spends"]:
            tx = rest.tx(x["txid"])
            if not tx:
                continue
            for vin in tx.get("vin", []):
                p, n = vin.get("txid"), vin.get("vout")
                if p in cbs and str(n) in cbs[p]["outs"]:
                    cbs[p].setdefault("spent", {})[str(n)] = x["txid"]
        self.d["spent_index"] = True
        if verbose:
            print(f"{ts()} reward index: marked spent outputs for {len(self.d['spends'])} spending txs", flush=True)

    def sync(self, rest, pools, chain, blocks_meta, top, ancestor, floor, sweep_sats, verbose):
        """Bring the index up to `top`. Returns the list of new spend records."""
        if self.d["scanned_to"] is not None and ancestor is not None and ancestor < self.d["scanned_to"]:
            self.rollback(ancestor)
        if not self.d.get("spent_index") and self.d["scanned_to"] is not None:
            self.index_spent_outputs(rest, verbose)
        before = len(self.d["spends"])
        backfill = self.d["scanned_to"] is None
        if backfill:
            self.d["spent_index"] = True  # a fresh index marks outputs as it goes
        if backfill:
            start = floor
            print(f"{ts()} reward index: backfilling from {start} to {top}, one pass over the raw blocks", flush=True)
        else:
            start = self.d["scanned_to"] + 1
        if start <= top:
            hashes = {}
            if top - start + 1 > 3:
                first = rest.hash_at(start)
                for hdr in rest.headers(first, top - start + 1):
                    hashes[hdr["height"]] = (hdr["hash"], hdr["time"])
            for h in range(start, top + 1):
                if h in hashes:
                    bh, t = hashes[h]
                else:
                    bh = chain.get(h) or rest.hash_at(h)
                    meta = blocks_meta.get(str(h), {})
                    t = meta.get("time") or rest.json(f"headers/1/{bh}.json")[0]["time"]
                label = blocks_meta.get(str(h), {}).get("pool")
                self.process_block(rest, pools, h, bh, t, label)
                if verbose and (h - start) % 1000 == 999:
                    print(f"{ts()} reward index at {h}", flush=True)
        new = [x for x in self.d["spends"][before:] if x["txid"] not in self.dropped]
        events = []
        if backfill:
            sweep_sats = 0  # history is recorded, not announced
        if sweep_sats:
            for x in new:
                if x["cb_sats"] >= sweep_sats and x["n_out"] <= 2:
                    events.append({"type": "reward_sweep", "level": "INFO", "height": x["h"], "txid": x["txid"], "btc": x["cb_sats"] / 1e8,
                                   "labels": x["labels"], "n_cb": x["n_cb"], "n_out": x["n_out"]})
        counts = {}
        for c in self.d["coinbases"].values():
            counts[c["label"]] = counts.get(c["label"], 0) + 1
        groups = self.wallet_groups()
        # Each pair alerts once. The pairs recorded under the first identity rule, in
        # "overlaps", were mostly pools joined through their own miners, so this rule keeps
        # its own list, and its first run records today's pairs without an alert. A pair
        # that really forms later is then not muted by an old one.
        quiet = backfill or "overlap_pairs" not in self.d
        seen = self.d.setdefault("overlap_pairs", [])
        for pair, tie in self.overlaps(groups).items():
            if list(pair) in seen:
                continue
            seen.append(list(pair))
            if not quiet and counts.get(pair[0], 0) >= 100 and counts.get(pair[1], 0) >= 100:
                events.append({"type": "label_overlap", "level": "ALERT", "labels": list(pair), "shared_address": tie[0],
                               "addresses": list(tie), "blocks": [counts[pair[0]], counts[pair[1]]]})
        # The share is of reward, not of blocks: what the wallet's addresses were paid in every
        # block of the day, whoever found it, over the reward of all of them.
        take, total, n = self.wallet_shares(groups, NOW - 86400)
        for g in groups:
            sats, paid = take.get(g, (0, 0))
            key = "|".join(sorted(g))
            if len(g) >= 2 and total and sats >= WALLET_SHARE_ALERT * total and key not in self.d.setdefault("reward_share_alerts", []):
                self.d["reward_share_alerts"].append(key)
                if backfill:
                    continue
                events.append({"type": "wallet_share", "level": "ALERT", "labels": sorted(g), "share": round(100 * sats / total, 1),
                               "sats": sats, "of_sats": total, "paid_blocks": paid, "of": n})
        self.save()
        return events

    def clusters(self):
        parent = {}

        def find(x):
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        for x in self.d["spends"]:
            real = [a for a in x["ins"] if not a.startswith("prefork:")]
            for a in real[1:]:
                parent[find(real[0])] = find(a)
        out = {}
        for a in list(parent):
            out.setdefault(find(a), set()).add(a)
        return out

    def identity_addresses(self):
        """Address -> set of labels for which it is the pool's own wallet: paid in at least 90% of
        that label's blocks (and at least 5), counted once per block however many outputs it has,
        and taking more than half of the coinbase in more than half of them. A pool that keeps the
        reward, or a solo miner, pays its own address nearly all of every coinbase. In a pool that
        pays its miners in the coinbase only a miner doing most of the pool's work can qualify;
        its other big miners and its fee output are paid in nearly every block too, but a few
        percent of each or less. Only one address can take more than half of a coinbase, so a
        label has at most one own address and its name can never tie two wallets together."""
        blocks, paid, most = {}, {}, {}
        for c in self.d["coinbases"].values():
            label = c["label"]
            blocks[label] = blocks.get(label, 0) + 1
            by_spk = {}
            for spk, v in c["outs"].values():
                by_spk[spk] = by_spk.get(spk, 0) + v
            half = sum(by_spk.values()) / 2
            for spk, v in by_spk.items():
                key = (label, spk)
                paid[key] = paid.get(key, 0) + 1
                if v > half:
                    most[key] = most.get(key, 0) + 1
        out = {}
        for (label, spk), n in most.items():
            if blocks[label] >= 5 and n > blocks[label] / 2 and paid[(label, spk)] >= 0.9 * blocks[label]:
                out.setdefault(spk_to_address(bytes.fromhex(spk)) or spk, set()).add(label)
        return out

    def wallet_groups(self):
        """Labels merged by shared wallet: one identity address paid under several names, or identity
        addresses co-spent in one cluster. Returns {frozenset(labels): (own, addresses)}: own maps
        each label to its own address, addresses is the whole wallet (those addresses and every
        address spent together with them). A label with no own address is in no wallet."""
        clusters = self.clusters()
        root = {a: r for r, members in clusters.items() for a in members}
        own = {l: a for a, ls in self.identity_addresses().items() for l in ls}  # one per label
        by_root = {}
        for l, a in own.items():
            by_root.setdefault(root.get(a, a), set()).add(l)
        return {frozenset(ls): ({l: own[l] for l in ls}, clusters.get(r, {r})) for r, ls in by_root.items()}

    def overlaps(self, groups=None):
        """Pairs of named labels that share a wallet -> the two labels' own addresses, which tie
        them: one address paid under both names, or two addresses spent together."""
        found = {}
        for g, (own, _) in (self.wallet_groups() if groups is None else groups).items():
            ls = sorted(l for l in g if named(l))
            for i in range(len(ls)):
                for j in range(i + 1, len(ls)):
                    found[(ls[i], ls[j])] = (own[ls[i]], own[ls[j]])
        return found

    def wallet_shares(self, groups, since=None):
        """Each wallet's take of the block reward: the coinbase outputs' value (subsidy plus fees)
        paid to its addresses in every block, whoever found it, and how many blocks paid it
        anything at all. Counts coinbases with header time at or after `since`, or all of them.
        Returns ({labels: [sats, blocks]}, sats of all blocks, number of blocks)."""
        owner = {a: g for g, (_, addrs) in groups.items() for a in addrs}
        addr_of, take = {}, {}
        total = n = 0
        for c in self.d["coinbases"].values():
            if since is not None and (c.get("t") or 0) < since:
                continue
            n += 1
            hit = set()
            for spk, v in c["outs"].values():
                total += v
                a = addr_of.get(spk)
                if a is None:
                    a = addr_of[spk] = spk_to_address(bytes.fromhex(spk)) or spk
                g = owner.get(a)
                if g is not None:
                    take.setdefault(g, [0, 0])[0] += v
                    hit.add(g)
            for g in hit:
                take[g][1] += 1
        return take, total, n

    def summary(self, tip):
        """Per label: blocks, what was mined, and what happened to it. A coinbase with one or two
        value outputs is the pool's own reward; one with three or more pays miners in the block,
        and only its outputs to the pool's own addresses count as the pool's. own_* covers the
        pool's rewards, paid_mined the miners'. recent is the label's last 20 coinbases."""
        spend_at = {x["txid"]: x for x in self.d["spends"]}
        exact = self.d.get("spent_index", False)
        by_label = {}
        for c in self.d["coinbases"].values():
            by_label.setdefault(c["label"], []).append(c)
        per = {}
        for label, cs in by_label.items():
            cs.sort(key=lambda c: c["h"])
            own_addrs = {o[0] for c in cs if sum(1 for o in c["outs"].values() if o[1] > 0) < 3 for o in c["outs"].values()}
            p = {"blocks": len(cs), "mined": 0, "matured": 0, "moved": 0, "n_spends": 0, "last_t": None, "last_kind": None,
                 "cls": {}, "nouts": [], "by_spk": {}, "own_mined": 0, "own_matured": 0, "own_moved": 0,
                 "paid_mined": 0, "recent": cs[-20:]}
            for c in cs:
                sats = sum(v for _, v in c["outs"].values())
                matured = tip >= mature_at(c["h"], c.get("t"))
                p["mined"] += sats
                p["cls"][c.get("cls", "O")] = p["cls"].get(c.get("cls", "O"), 0) + 1
                p["nouts"].append(len(c["outs"]))
                if matured:
                    p["matured"] += sats
                for n, (spk, v) in c["outs"].items():
                    p["by_spk"][spk] = p["by_spk"].get(spk, 0) + v
                    own = spk in own_addrs
                    spent = c.get("spent", {}).get(n)
                    if own:
                        p["own_mined"] += v
                        p["own_matured"] += v if matured else 0
                    else:
                        p["paid_mined"] += v
                    if spent:
                        p["moved"] += v
                        p["own_moved"] += v if own else 0
                        x = spend_at.get(spent)
                        if x and (p["last_t"] is None or x["t"] > p["last_t"]):
                            p["last_t"], p["last_kind"] = x["t"], x["kind"]
            per[label] = p
        if not exact:
            # Index built before outputs carried spent marks: fall back to the spend records' labels.
            for p in per.values():
                p["moved"] = p["own_moved"] = 0
            for x in self.d["spends"]:
                for label, sats in x["labels"].items():
                    p = per.get(label)
                    if p:
                        p["moved"] += sats
                        p["own_moved"] += sats
                        p["n_spends"] += 1
                        if p["last_t"] is None or x["t"] > p["last_t"]:
                            p["last_t"], p["last_kind"] = x["t"], x["kind"]
        return sorted(per.items(), key=lambda kv: -kv[1]["blocks"])



def short(h):
    return h[:8] + ".." + h[-8:]


def explorer_check(base, st, H, X, events, verbose):
    base = base.rstrip("/")

    def fetch(paths):
        last = None
        for p in paths:
            try:
                return http_get(base + p, timeout=15, retries=1).decode().strip()
            except Exception as e:  # noqa: BLE001
                last = e
        raise last

    try:
        etip = int(fetch(["/api/blocks/tip/height", "/api/v1/blocks/tip/height"]))
    except Exception as e:  # noqa: BLE001
        st["explorer_fail_runs"] = st.get("explorer_fail_runs", 0) + 1
        if verbose:
            print(f"{ts()} explorer unreachable ({st['explorer_fail_runs']}): {e}")
        if st["explorer_fail_runs"] == 10:
            events.append({"type": "explorer_unreachable", "level": "INFO", "runs": 10, "explorer": base})
        return
    st["explorer_fail_runs"] = 0
    st["explorer_tip"] = etip
    st["explorer_url"] = base
    mismatch = False
    ehash = None
    if etip >= H:
        try:
            ehash = fetch([f"/api/block-height/{H}", f"/api/v1/block-height/{H}"])
            if not re.fullmatch(r"[0-9a-fA-F]{64}", ehash):
                raise ValueError(f"explorer returned something other than a block hash: {ehash[:40]!r}")
            mismatch = ehash != X
        except Exception:  # noqa: BLE001
            pass
    st["explorer_mismatch_runs"] = st.get("explorer_mismatch_runs", 0) + 1 if mismatch else 0
    st["explorer_behind_runs"] = st.get("explorer_behind_runs", 0) + 1 if etip - H >= 3 else 0
    m, b = st["explorer_mismatch_runs"], st["explorer_behind_runs"]
    if m == 2 or (m > 2 and m % 30 == 0):
        events.append({"type": "explorer_mismatch", "level": "ALERT", "runs": m, "explorer": base,
                       "height": H, "our_hash": X, "explorer_hash": ehash, "explorer_tip": etip})
    if b == 3 or (b > 3 and b % 30 == 0):
        events.append({"type": "node_behind_explorer", "level": "ALERT", "runs": b, "explorer": base,
                       "our_tip": H, "explorer_tip": etip})


def blk_info(b):
    if b["ntx"] is None:
        return "no block data on this node"
    return f"{b['ntx']} tx, {ts(b['time'])}"


def md_for(e):
    t = e["type"]
    if t == "reorg":
        a, old, new = e["ancestor"], e["old"], e["new"]
        lo, hi = a["height"] + 1, a["height"] + e["depth"]
        lines = [f"## {ts()} - reorg depth {e['depth']} (heights {lo}-{hi})",
                 f"- Common ancestor: {a['height']} `{a['hash']}`",
                 "- Disconnected:"]
        lines += [f"  - {b['height']} {b['pool']} `{b['hash']}` ({blk_info(b)})" for b in old]
        lines.append("- Replaced by:")
        lines += [f"  - {b['height']} {b['pool']} `{b['hash']}` ({blk_info(b)})" for b in new]
        nt = e["new_tip"]
        extra = nt["height"] - hi
        lines.append(f"- New tip: {nt['height']} `{nt['hash']}`" + (f" ({extra} further blocks)" if extra > 0 else ""))
        return "\n".join(lines) + "\n\n"
    if t == "reorg_beyond_window":
        return (f"## {ts()} - reorg deeper than the {e['window']}-block window\n"
                f"- Previous tip {e['old_tip']['height']} `{e['old_tip']['hash']}`, new tip {e['new_tip']['height']} `{e['new_tip']['hash']}`\n"
                f"- No common ancestor at or above height {e['window_floor']}; window reseeded\n\n")
    if t == "explorer_mismatch":
        return (f"## {ts()} - explorer disagreement at height {e['height']} ({e['runs']} consecutive checks)\n"
                f"- Our block `{e['our_hash']}`\n- {e['explorer']} block `{e['explorer_hash']}` (explorer tip {e['explorer_tip']})\n\n")
    if t == "node_behind_explorer":
        return (f"## {ts()} - node behind explorer ({e['runs']} consecutive checks)\n"
                f"- Our tip {e['our_tip']}, {e['explorer']} tip {e['explorer_tip']}\n\n")
    if t == "label_overlap":
        nb = e.get("blocks", ["?", "?"])
        a = e.get("addresses") or [e.get("shared_address", "?")] * 2
        tie = f"both pay `{a[0]}`" if a[0] == a[1] else f"their own addresses `{a[0]}` and `{a[1]}` are spent together"
        return (f"## {ts()} - one wallet behind two pool names: {e['labels'][0]} and {e['labels'][1]}\n"
                f"- {nb[0]} and {nb[1]} blocks since the fork; {tie}\n\n")
    if t == "wallet_share":
        return (f"## {ts()} - one wallet was paid {e['share']}% of the block reward of the last 24 hours\n"
                f"- {e['sats'] / 1e8:.2f} of {e['of_sats'] / 1e8:.2f} BTC; {e['paid_blocks']} of the {e['of']} blocks paid it, at any fraction\n"
                f"- It holds the own address of {', '.join(e['labels'])}\n\n")
    if t == "reward_sweep":
        who = ", ".join(f"{k} {v / 1e8:.3f} BTC" for k, v in e["labels"].items())
        return (f"## {ts()} - reward movement of {e['btc']:.3f} BTC at height {e['height']}\n"
                f"- {e['n_cb']} coinbase outputs spent into {e['n_out']} output(s) in `{e['txid']}`\n- {who}\n\n")
    return f"## {ts()} - {t}\n- {json.dumps({k: v for k, v in e.items() if k not in ('type', 'level')})}\n\n"


def line_for(e):
    t = e["type"]
    if t == "reorg":
        lo = e["ancestor"]["height"] + 1
        hi = lo + e["depth"] - 1
        out = ",".join(b["pool"] for b in e["old"])
        inn = ",".join(b["pool"] for b in e["new"])
        return f"{e['level']} reorg depth={e['depth']} heights={lo}-{hi} out=[{out}] in=[{inn}] tip={e['new_tip']['height']}"
    if t == "explorer_mismatch":
        return f"ALERT explorer disagrees at {e['height']}: ours {short(e['our_hash'])} theirs {short(e['explorer_hash'] or '?')} ({e['runs']} checks)"
    if t == "node_behind_explorer":
        return f"ALERT node at {e['our_tip']}, explorer at {e['explorer_tip']} ({e['runs']} checks)"
    if t == "reorg_beyond_window":
        return f"ALERT reorg deeper than window: {e['old_tip']['height']} -> {e['new_tip']['height']}, floor {e['window_floor']}"
    if t == "reward_sweep":
        who = ", ".join(f"{k} {v / 1e8:.2f}" for k, v in e["labels"].items())
        return f"INFO reward sweep {e['btc']:.2f} BTC at {e['height']}: {e['n_cb']} coinbase outputs -> {e['n_out']} output(s); {who}"
    if t == "label_overlap":
        nb = e.get("blocks", ["?", "?"])
        a = e.get("addresses") or [e.get("shared_address", "?")] * 2
        tie = f"address {a[0][:16]}.." if a[0] == a[1] else f"addresses {a[0][:16]}.. and {a[1][:16]}.. spent together"
        return f"ALERT one wallet behind both {e['labels'][0]} ({nb[0]} blocks) and {e['labels'][1]} ({nb[1]} blocks); {tie}"
    if t == "pool_share_high":
        return f"ALERT {e['pool']} found {e['share']}% of the last {e['hours']} h ({e['blocks']}/{e['of']} blocks)"
    if t == "block_rate_step":
        return f"ALERT block pace {e['ratio']}x the prior day: {e['blocks_6h']} blocks in 6 h against {e['expected_6h']} expected"
    if t == "orphan_wins":
        return f"ALERT {e['pool']} won {e['wins']} depth-1 reorgs against other pools in {e['hours']} h"
    if t == "wallet_share" and "paid_blocks" in e:
        return (f"ALERT one wallet was paid {e['share']}% of all block reward in the last 24 h ({e['sats'] / 1e8:.2f} of "
                f"{e['of_sats'] / 1e8:.2f} BTC); {e['paid_blocks']} of the {e['of']} blocks paid it, at any fraction. "
                f"It holds the own address of {', '.join(e['labels'])}")
    if t == "wallet_share":
        # Logged before the check measured reward: it added up every block found under the
        # labels it had tied to one wallet, whatever part of each block the wallet was paid.
        return (f"ALERT {e['share']}% of the blocks in the 24 h before it ({e['blocks']}/{e['of']}) were found under labels an "
                f"earlier rule tied to one wallet: {', '.join(e['labels'])}. A block count, not the wallet's share of the reward")
    if t == "unattributed_share":
        base = f"; prior week {e['baseline_share']}%" if e.get("baseline_share") is not None else ""
        return (f"ALERT blocks no pool name claims: {e['share']}% of the last {e['hours']} h ({e['blocks']}/{e['of']} blocks "
                f"under {e['labels']} solo, unknown or category labels{base}). A pool paying each miner at its own address looks like this")
    if t == "invalid_block" and e.get("maturity"):
        m = e["maturity"]
        more = f", and {m['more']} more early coinbase spend{'s' if m['more'] > 1 else ''}" if m.get("more") else ""
        return (f"ALERT block {e['height']} {e['hash']} is invalid under the Knots 29.4.3 coinbase maturity rule; "
                f"mined by {one_line(m['pool'])}. It spends the coinbase of block {m['coin_height']} "
                f"({one_line(m['coin_pool'])}) at depth {m['depth']}{more}. 29.4.3 requires {m['need']} blocks "
                f"for that coinbase and 29.4.2 requires {m['need_2942']}, so nodes still on 29.4.2 accept this "
                f"spend. This node cannot follow a chain built on this block")
    if t == "invalid_block":
        who = ", ".join(f"{p} {n}" for p, n in e["pools"].items()) or "unknown"
        return (f"ALERT block {e['height']} {e['hash'][:16]} is invalid under this node's rules; mined by {who}. "
                f"A miner on other rules forks off the chain each time it builds on it")
    if t == "refused_branch_ahead":
        src = []
        if e.get("explorer"):
            x = e["explorer"]
            src.append(f"{one_line(x['name'], 40)} is at {x['tip']} and its block {e['height']} is the one refused here")
        if e.get("peers"):
            p = e["peers"]
            ag = ", ".join(f"{one_line(k, 12)} x{n}" for k, n in p["agents"].items())
            src.append(f"{p['n']} of {p['of']} peers on this chain that answered peer-crawl at {one_line(p['at'], 20)} "
                       f"send headers on it up to {p['best']}, work checked ({ag})")
        tail = ("Nodes still on Knots 29.4.2 follow that branch; this node and other nodes on 29.4.3 or 29.5 do not" if e.get("split")
                else "Nodes that accept that block follow that branch; this node does not")
        return (f"ALERT the branch this node refused at block {e['height']} {e['hash']} may be the majority: it reaches "
                f"{e['best']}, {e['lead']} blocks past this node's tip {e['active_height']}. {'; '.join(src)}. {tail}")
    if t == "competing_branch":
        who = ", ".join(f"{p} {n}" for p, n in e["pools"].items()) or "blocks not yet validated"
        return (f"ALERT competing branch of {e['branchlen']} blocks from height {e['forked_at']}: its tip {e['tip_height']} "
                f"against ours {e['active_height']} ({e['status']}); mined by {who}")
    return f"{e.get('level', 'INFO')} {t} " + json.dumps({k: v for k, v in e.items() if k not in ('type', 'level')})



# Bitcoin Knots knot mark, from src/qt/res/src/bitcoinknots-logo.svg in the Knots
# repository (MIT; designers Kurtis Stirling, Blissmode, Skyler, Steven Hay).
KNOTS_PATHS = (
    "M540.681 696.414C529.339 653.751 478.297 622.884 453.145 587.814C416.799 537.137 417.823 468.303 461.839 414.562C474.635 428.893 477.708 431.72 495.107 447.83C464.819 485.851 462.481 522.417 483.666 555.915C514.484 604.645 576.678 630.626 586.815 695.55C586.815 695.55 563.783 696.062 540.681 696.414Z",
    "M639.533 534.328C672.801 560.942 707.293 587.769 706.034 630.028C704.183 692.176 655.731 716.019 589.886 717.047C581.943 717.171 492.641 717.559 492.641 717.559C488.63 741.195 489.824 761.777 496.725 779.731C496.725 779.731 607.471 780.041 607.192 780.041C708.889 780.041 790.939 731.742 790.939 630.028C790.939 569.471 751.621 532.792 696.856 499.012C675.36 511.808 657.446 521.532 639.533 534.328Z",
    "M542.287 589.092C531.976 579.426 518.232 567.084 509.019 556.336C589.978 450.901 687.227 449.366 689.209 369.541C690.26 327.228 653.826 303.713 613.233 296.005C616.829 273.396 615.802 256.953 612.205 238.455C685.684 239.997 761.525 290.867 761.525 369.541C761.525 481.61 638.981 473.105 542.287 589.092Z",
    "M406.796 718.134H372.746L372.768 291.899C372.768 291.899 476.276 291.899 526.904 291.899C532.042 273.914 531.082 255.477 525.282 238.158H270V244.424C305.969 272.369 312.524 295.041 312.524 337.212V680.378C312.524 718.257 302.886 748.184 270 773.131V779.397C270 779.397 365.271 779.293 407.617 779.396C403.75 756.841 403.367 740.086 406.796 718.134Z",
    "M509.715 174.475C532.372 197.061 547.556 229.06 549.75 261.027C551.836 291.363 539.921 322.594 522.283 347.389C532.329 358.989 544.368 369.198 555.683 378.22C577.948 349.335 591.421 316.778 593.544 280.178C597.443 212.944 564.807 160.188 509.362 125C470.561 148.692 446.749 175.499 431.333 216.874C447.476 216.874 463.899 216.839 480.148 216.874C485.8 201.973 498.221 185.63 509.715 174.475Z",
    "M538.662 801.18C531.334 816.154 521.386 831.937 509.421 843.548C486.765 820.963 471.581 787.94 469.386 755.973C467.301 725.637 472.607 690.04 491.105 659.723C479.333 647.439 468.585 637.715 457.325 627.478C435.23 662.933 427.715 700.222 425.592 736.822C421.86 801.18 455.734 858.859 509.775 892C545.777 870.016 573.708 841.218 587.267 801.286C571.124 801.286 554.981 801.286 538.733 801.251L538.662 801.18Z",
    "M606.039 440.395C573.436 417.311 500.015 378.767 477.809 314.504H430.436C447.05 385.719 505.794 430.763 559.28 475.073C574.181 461.976 586.513 454.268 606.039 440.395Z",
)


TIPS = {
    "node": "The node answered its REST interface this run. Three misses in a row is an alert.",
    "explorer": "The explorer's block hash at our tip height is compared with ours once a minute. A different hash for 2 consecutive checks, or the explorer 3 or more blocks ahead for 3 checks, is an alert.",
    "reorgs": "A reorg is counted when the active chain's hash at an already-seen height changes. Depth is the number of blocks replaced. Depth 1 is an ordinary tie between two blocks found seconds apart; depth 2 or more is an alert.",
    "last_alert": "Most recent event that was emailed: a reorg of depth 2 or more, an explorer disagreement, a node that fell behind, a node outage, two substantial pool names found sharing one wallet, or one of the concentration checks: a pool above 45 percent of 6 hours, a step in block pace, one pool winning repeated ties, or blocks no pool name claims above 30 percent of 24 hours.",
    "tip": "Height and hash of the node's best block at the time this page was generated.",
    "pool": "A pool named in the coinbase tag and paid in the coinbase wins; otherwise the first payout address in Kilombino's pool list, then the tag. Both are chosen by the miner, so a name is a claim, not proof.",
    "blocks24": "Blocks whose header time falls in the last 24 hours. Shares are block counts and carry a few points of statistical noise.",
    "share24": "This pool's blocks divided by all blocks in the last 24 hours.",
    "builder": "Read from the coinbase layout the DATUM gateway writes. DATUM pool: the unique-id push is 7 or more bytes, which the gateway writes only with a DATUM pool upstream, so the node running that gateway built the block, normally the miner's own; a pool's public stratum port served by the pool's own gateway looks the same. Gateway, stratum v1: a 3-byte unique-id push, the gateway running standalone, so the node of whoever owns the payout address built the block. Other software: a coinbase this page does not recognize.",
    "pool_share": "Share of a recent window of blocks, by pool (choose the window with the selector), from the coinbase payout address then tag. Block counts carry a few points of noise. The point of the ring is concentration: one pool at or above half the hashrate can rewrite recent history, so a single dominant slice is the reorg risk this page watches for.",
    "recent_blocks": "Each card is one block: height, pool, transaction count, total reward, and how long ago it arrived. Colour is the pool, matching the share ring; a block from a pool outside the day's top seven is grey. Age counts up from the block's header time by your device clock.",
    "hour": "Hour by block header time, labeled in your browser's time zone (the server's zone without JavaScript). Buckets are whole hours. The current hour is still filling.",
    "hourshare": "This pool's share of that hour's blocks. The three columns are the three largest pools of the day. Cells at or above half are marked.",
    "blocks_fork": "All blocks this label has mined since the fork at height 961640.",
    "payout": "How the reward leaves this label's blocks, read from its last 20 coinbases, so a pool that changes how it pays shows up within a day or two: the median number of value-bearing outputs and the share of all value paid to the single most-paid address. Paid to miners in the coinbase: three or more outputs, the shares are in the block itself. Paid to the finder in the coinbase: one or two outputs but to a different address nearly every block, so whoever found the block was paid in it. Paid in the coinbase to one address, not the pool's: one or two outputs with most of the value to an address that is not one of the pool's known addresses, while the pool's own address takes a small share such as its fee. Held by the pool, paid later: one or two outputs with most of the value to one address, so the pool receives every reward and pays miners afterwards from its balance; earlier versions of this page called this pool custody. Solo: one miner paying their own address. All to one address: a label this page cannot place as a pool or a solo miner.",
    "mined": "Sum of this pool's coinbase outputs since the fork: subsidy plus fees, in BTC. For a pool that pays its miners in the coinbase, most of this went straight to the miners; hover the number for the split.",
    "matured": "The pool's own rewards that are spendable now. Its miners' shares paid in the coinbase are not counted here, or in Moved and Held. Mined at least 100 blocks ago, with two exceptions under Knots 29.4.3 and 29.5, whose rules this node follows: coinbases from block 973440 to 979820 stay locked until block 979920, and coinbases from block 979919 on stay locked for 25,920 blocks (about 180 days); those from 979821 to 979918 need the usual 100. Rewards mined once the median time past reaches 2027-09-01 00:00 UTC go back to 100 blocks.",
    "moved": "The pool's own coinbase outputs that have been spent in any later transaction, whether a payout to miners, a consolidation, or a transfer. The chain shows movement, not a sale.",
    "moved_pct": "Moved divided by matured. 100 percent means every spendable reward has left the coinbase address.",
    "held": "The pool's own rewards not yet moved, including ones not yet mature. A pool that pays its miners in the coinbase holds nothing of theirs; what it holds is its own output, if it takes one.",
    "last_move": "Header time of the latest transaction spending this pool's coinbase outputs, and its shape: payout has 3 or more outputs, sweep gathers several rewards into 1 or 2 outputs, transfer moves one reward to 1 or 2 outputs.",
    "wallet": "A label's own address is paid in at least 90 percent of its blocks and takes more than half of the reward in more than half of them, the way a pool that keeps the reward or a solo miner is paid. A miner paid a few percent of nearly every block of a pool that pays in the coinbase is not the pool, and neither is a fee output, so neither counts. A wallet is that address and every address spent together with it in one transaction, which means one key holder; an exchange holding many people's coins is one key holder too. Labels whose own addresses are in one wallet are merged.",
    "wallet_labels": "The other labels whose own address is in this wallet.",
    "wallet_share": "A wallet's reward share is what its addresses were paid in every block, whoever found it, divided by the reward of all blocks in the same time. Reward is the coinbase outputs' value: subsidy plus fees. Blocks paid counts the blocks whose coinbase paid the wallet anything, at any fraction.",
    "wallet_share24": "Reward paid to this wallet's addresses in the last 24 hours, in every block whoever found it, divided by the reward of all blocks in those 24 hours. Reward is the coinbase outputs' value: subsidy plus fees.",
    "wallet_paid24": "Blocks in the last 24 hours whose coinbase paid this wallet anything, at any fraction of the reward.",
    "wallet_share_fork": "The same share over every block since the fork at height 961640.",
    "wallet_paid_fork": "Blocks since the fork whose coinbase paid this wallet anything.",
    "wallet_alert": "An alert is emailed when one wallet that holds the own address of two or more labels is paid a third or more of all block reward in the last 24 hours.",
    "height": "Block height.",
    "time": "Block header time, set by the miner, shown in your browser's time zone (the server's zone without JavaScript).",
    "tags": "The primary and secondary coinbase tags as the gateway wrote them: pool or operator first, then the miner's own tag.",
    "txs": "Transactions in the block, including the coinbase.",
    "outputs": "Value-bearing outputs of the coinbase transaction.",
    "reward": "Total value of the coinbase outputs: subsidy plus fees.",
    "fees": "Reward minus the subsidy for that height.",
    "hdr": "Read from the 164-byte header. Every block since the fork has three nonce fields: nonce is the ASIC's 32-bit nonce, nonce2 the gateway's second nonce, nonce3 the Sia time slot, which Sia-protocol ASICs fill with the timestamp ('time in slot 3'); software that leaves it zero is not driving a Sia-protocol miner. Profile is the low two bits of the flags byte and picks one of four header layouts; every block so far is profile 0. 'Time roll allowed' is flag bit 4, set by a gateway configured to let the hasher roll the timestamp, with the real time recovered from the offset. An offset without the flag is ignored by the node for timekeeping and acts as extra nonce space; 'time in offset field' marks software that writes the timestamp there instead of slot 3. 'xor key' means the miner used the header's xor mask.",
    "mv_pool": "Labels of the coinbases this transaction spent, with the BTC from each.",
    "mv_btc": "Total coinbase value this transaction spent.",
    "mv_in": "Number of coinbase outputs consumed.",
    "mv_out": "Number of value-bearing outputs.",
    "shape": "Payout has 3 or more outputs, sweep gathers several rewards into 1 or 2 outputs, transfer moves one reward to 1 or 2 outputs.",
    "choose_share": "This pool's blocks divided by all blocks in the last 7 days by header time.",
    "choose_bpd": "Blocks this pool found per day over the last 7 days. On a pool that pays every block, this is how often a payout arrives.",
    "choose_datum": "Whether the pool runs a DATUM service that your own DATUM gateway can connect to. Verified means this site completed a real DATUM handshake with the pool's published pubkey, the opening exchange a gateway makes, and closed the session; the time is when. Published, failing means the endpoint and key are on the pool's site but the last handshake failed, with the reason. No pubkey means the service cannot be verified, only the port checked. The fee is what the pool's site says, read on the date in pools.json.",
    "choose_sv1": "Public stratum v1 endpoints that answered a probe with work for this chain. Ports come from the pool's own pages, read every hour, as well as this site's list, so a port a page adds is probed the next hour. A port another site names on the pool's own domain is probed too and marked as named on another site. Closed means the pool's own site says the path is closed, whatever the port still answers. The fee is what the pool's site says, read on the date in pools.json.",
    "survey_path": "The same reading as the Choosing a pool table: DATUM only when the pool has a DATUM service and no stratum port on file handed out work for this chain this hour; DATUM, also takes stratum when stratum ports handed out work too; stratum only when no DATUM service was found. A port that answers a subscribe but gives the probe no job, even after it authorizes a throwaway worker, does not count. The count is how many stratum ports handed out work.",
    "choose_claims": "What the pool's own pages claim, next to what this site's probe found, checked every hour: a path the site calls closed (do its ports still answer a subscribe and hand out work for this chain?), the DATUM service the site publishes (does a real handshake verify it?), and the stratum ports the page lists (do they answer?). Agrees and differs are the probe's reading of the pool's own words. On a port the site calls closed, and on any port that answers a subscribe without a job, the probe also authorizes a throwaway worker and watches whether the pool accepts it and sends work. That is as far as it goes: it never submits a share, so whether shares sent there are credited or paid is not measured.",
    "choose_changes": "What pools changed lately: dated statements from their own pages, and what the chain shows. The chain part is measured from this site's coinbase index, day by day: when a pool's blocks switched between being built by its own stratum server and through DATUM gateways with the pool upstream, and when the number of coinbase outputs changed size class. A switch is reported once it has held for a full day. Gateway names are the distinct second coinbase tags seen in the pool's blocks that day.",
    "choose_paid": "Measured from this pool's last 20 coinbases, not taken from its site: the median number of value-bearing outputs and the share of all value paid to the single most-paid address. Held by the pool, paid later: one or two outputs with most of the value to one address. Paid in the coinbase: the miners, or the finder, are paid in the block itself.",
    "choose_trust_v1": "On a public stratum v1 port the pool's node always builds the block, so you hand it the choice of transactions. Whether it also holds your reward is the measured payout column.",
    "choose_trust_gw": "With your own DATUM gateway your node builds the block and the pool only sets the coinbase outputs. Neither means the block is yours and the reward reaches you in the coinbase. You still rely on the pool's share accounting, which you can check in every block.",
    "risk_share": "The pool that found the most blocks in the window, and its share. Names come from the coinbase, so this is the share of a label; the wallet table below merges labels that share a wallet.",
    "risk_confs": "Smallest number of confirmations at which the largest pool's 3-day share gives reversal odds under the stated level, by the whitepaper formula. None means the pool holds half or more and no count is safe.",
    "risk_table": "Probability that a pool with the given share reverses a payment after that many confirmations, if the whole pool mines a private chain from the moment of the payment. The whitepaper formula with Poisson attacker progress; it assumes no other hashrate joins.",
    "risk_monitor": "Four checks run every minute. Share: one pool above 45 percent of the last 6 hours, with at least 40 blocks. Pace: blocks in the last 6 hours under 65 or over 150 percent of the prior day's pace, skipped across a difficulty retarget. Ties: one pool winning 3 or more depth-1 reorgs against other pools in 24 hours, which is what selfish mining looks like from outside. Unclaimed: blocks under solo, unknown or category labels at 30 percent or more of the last 24 hours, with at least 60 blocks, which is what a pool paying each miner at its own address looks like; the prior week is shown for scale. Each alert repeats at most once per window.",
    "choose_canary": "A canary is a small miner of ours pointed at the pool with a fresh address, on the path named. Paid in the coinbase means our address appeared in one of the pool's coinbases. Paid later means a transaction spending the pool's coinbase paid it. Waiting means no payment has been seen yet.",
    "level": "INFO is logged. ALERT is logged and emailed.",
    "event": "Reorgs name the pools on both sides. Explorer and node events say which check failed and for how many consecutive runs.",
}
# The page's tabs, in order. The first is the one it opens on.
TABS = [("reorgs", "Reorgs"), ("share", "Pool share"), ("rewards", "Rewards"), ("choose", "Choosing a pool"), ("node", "Run your own node"), ("method", "Method")]

CLASS_TIPS = {
    "D": "Unique-id push of 7 or more bytes: the gateway that built this template had a DATUM pool upstream, so the pool could not choose the transactions. That gateway is normally the miner's own; a pool's public stratum port served by the pool's own gateway looks the same, and then the pool's node built the block.",
    "G": "Unique-id push of 3 bytes: the DATUM gateway running standalone, serving stratum v1. The node of whoever owns the payout address built this template.",
    "O": "A coinbase layout this page does not recognize. Not built by the DATUM gateway software.",
}
KIND_TIPS = {"payout": "3 or more outputs: rewards distributed to miners.",
             "sweep": "Several rewards gathered into 1 or 2 outputs.",
             "transfer": "One reward moved to 1 or 2 outputs."}


ALGO_PATH = re.compile(r"https?://([^/\s]+)/[^\s,;)]*blake2b[^\s,;)]*", re.I)


def shown_source(text):
    """A source note as the page shows it: a URL whose path names the hash algorithm is shown as
    its host alone, since the page calls the chain Bitcoin. Links (href) keep the full URL."""
    return ALGO_PATH.sub(r"\1", text)


def tipped(label, tip, cls=""):
    E = html.escape
    c = f' class="{cls}"' if cls else ""
    return f'<span{c} tabindex="0" data-tip="{E(tip)}">{E(label)}</span>'


def th(label, key, cls="", width=""):
    a = (f' class="{cls}"' if cls else "") + (f' style="width:{width}"' if width else "")
    return f"<th{a}>{tipped(label, TIPS[key], 'tip')}</th>"


def stackable(page):
    """Give every td in tables marked class=stack a data-l label from its header, so the
    narrow-screen CSS can show label: value pairs instead of a sideways scroll."""
    def fix_table(m):
        t = m.group(0)
        rows = re.split(r"(?=<tr)", t)
        head_i = next((i for i, r in enumerate(rows) if r.startswith("<tr")), None)
        if head_i is None:
            return t
        labels = [re.sub(r"<[^>]+>", "", x).strip() for x in re.findall(r"<th[^>]*>(.*?)</th>", rows[head_i], re.S)]
        rows[head_i] = rows[head_i].replace("<tr>", '<tr class="head">', 1)
        for i in range(head_i + 1, len(rows)):
            if "colspan" in rows[i]:
                continue
            k = iter(labels)
            rows[i] = re.sub(r"<td(?=[\s>])", lambda _: f'<td data-l="{html.escape(next(k, ""))}"', rows[i])
        return "".join(rows)
    return re.sub(r'<table class="stack[^"]*">.*?</table>', fix_table, page, flags=re.S)


def pool_group(name):
    return "Unknown" if name.startswith("Unknown") or name.startswith("unknown") else name


CAT_VARS = [f"var(--cat-{i})" for i in range(1, 9)]


def pool_slug(name):
    out = "".join(c.lower() if c.isalnum() else "-" for c in name).strip("-")
    while "--" in out:
        out = out.replace("--", "-")
    return "pool-" + (out or "x")


def pool_colormap(ranked):
    """Assign the validated categorical slots to the day's top pools, in fixed rank order.
    Everyone past slot 7 shares the neutral 'other' colour, in both the donut and the block strip."""
    m = {}
    for i, (pool, _) in enumerate(ranked[:7]):
        m[pool] = CAT_VARS[i]
    return m


def slot_of(pool, m):
    return m.get(pool, "var(--cat-other)")


def donut_svg(slices, total, notes=None):
    """slices: list of (label, count, colour-var, slug-or-None). One ring, 2px surface gap; a slice
    with a slug links to that pool's row. notes[label] is appended to the hover text."""
    notes = notes or {}
    E = html.escape
    cx = cy = 100.0
    r, ir = 86.0, 54.0
    if total <= 0:
        return '<p class="note">No blocks in the last 24 hours.</p>'
    import math
    parts, ang = [], -90.0
    single = len(slices) == 1
    for label, count, colour, slug in slices:
        frac = count / total
        sweep = 359.999 if single else frac * 360.0
        a0, a1 = math.radians(ang), math.radians(ang + sweep)
        xo0, yo0 = cx + r * math.cos(a0), cy + r * math.sin(a0)
        xo1, yo1 = cx + r * math.cos(a1), cy + r * math.sin(a1)
        xi1, yi1 = cx + ir * math.cos(a1), cy + ir * math.sin(a1)
        xi0, yi0 = cx + ir * math.cos(a0), cy + ir * math.sin(a0)
        large = 1 if sweep > 180 else 0
        d = (f"M{xo0:.2f},{yo0:.2f} A{r:.0f},{r:.0f} 0 {large} 1 {xo1:.2f},{yo1:.2f} "
             f"L{xi1:.2f},{yi1:.2f} A{ir:.0f},{ir:.0f} 0 {large} 0 {xi0:.2f},{yi0:.2f} Z")
        seg = (f'<path d="{d}" fill="{colour}" stroke="var(--card)" stroke-width="2" stroke-linejoin="round">'
               f'<title>{E(label)}: {count} blocks ({100 * frac:.1f}%)'
               + (E(" · " + notes[label]) if notes.get(label) else "") + '</title></path>')
        parts.append(f'<a href="#{slug}">{seg}</a>' if slug else seg)
        ang += sweep
    centre = (f'<text x="{cx:.0f}" y="{cy - 3:.0f}" text-anchor="middle" class="donut-num">{total}</text>'
              f'<text x="{cx:.0f}" y="{cy + 15:.0f}" text-anchor="middle" class="donut-sub">blocks &#183; 24h</text>')
    return (f'<svg viewBox="0 0 200 200" class="donut" role="img" '
            f'aria-label="Share of the last 24 hours of blocks by pool">{"".join(parts)}{centre}</svg>')


def donut_legend(slices, total):
    E = html.escape
    li = []
    for label, count, colour, slug in slices:
        name = f'<a class="lnk" href="#{slug}">{E(label)}</a>' if slug else f'<span class="ln">{E(label)}</span>'
        li.append(f'<li><span class="sw" style="background:{colour}"></span>{name}'
                  f'<span class="lv">{count} &#183; {100 * count / total:.0f}%</span></li>')
    return f'<ul class="legend">{"".join(li)}</ul>'


def blocks_strip(latest, m):
    E = html.escape
    cards = []
    for c in latest:
        grp = pool_group(c["label"])
        colour = slot_of(grp, m)
        reward = sum(v for _, v in c["outs"].values()) / 1e8
        cards.append(
            f'<div class="blk"><div class="blk-top" style="background:{colour}"></div>'
            f'<div class="blk-h">{c["h"]}</div>'
            f'<div class="blk-pool" title="{E(c["label"])}">{E(c["label"])}</div>'
            f'<div class="blk-m">{c.get("ntx", "?")} tx</div>'
            f'<div class="blk-m">{reward:.3f} BTC</div>'
            f'<div class="blk-age">{tt(c["t"], "ago")}</div></div>')
    return f'<div class="blocks">{"".join(cards)}</div>' if cards else '<p class="note">No blocks yet.</p>'



STATUS_COLOR = {"active": "#5fbf2f", "valid-fork": "#2fb6c8", "valid-headers": "#d76aa6",
                "headers-only": "#d8912a", "invalid": "#cc4444"}


def fork_dag(branches, active, colormap, peers_at_tip, E, recent, keep=4):
    """The block tree. The kept chain runs along the top and carries on to the tip; a branch
    that lost sits below the height it contested and dead-ends there. Long uncontested runs
    collapse so the interesting parts sit together, and the most recent blocks are drawn
    one by one, which is where a new fork would appear."""
    first_recent = recent[0][0] if recent else (active["height"] + 1)
    stale_at = {}
    historical = []
    for br in branches:
        # A branch goes in the live tail only if it fits entirely inside it. One that
        # straddles the boundary is drawn on the historical side, which already knows how
        # to lay a multi-block branch out as a chain.
        if br["lost"] and all(b["height"] >= first_recent for b in br["lost"]):
            n = len(br["lost"])
            for i, blk in enumerate(br["lost"]):
                stale_at[blk["height"]] = (blk, br["status"] if i == n - 1 else None,
                                           i == 0, i == n - 1)
        else:
            historical.append(br)

    cols, prev_h = [], None
    for br in list(reversed(historical[:keep])):
        start = br["forked_at"] + 1
        if prev_h is not None and start - prev_h - 1 > 0:
            cols.append({"kind": "gap", "n": start - prev_h - 1})
        span = range(start, br["tip_height"] + 1)
        for i, h in enumerate(span):
            cols.append({"kind": "blocks", "height": h,
                         "kept": br["won"][i] if i < len(br["won"]) else None,
                         "stale": br["lost"][i] if i < len(br["lost"]) else None,
                         # a branch deeper than one block is a chain of its own: only its
                         # oldest block hangs off the main chain, only its tip dead-ends
                         "stale_root": i == 0,
                         "stale_tip": i == len(span) - 1,
                         "status": br["status"] if i == len(span) - 1 else None})
        prev_h = br["tip_height"]
    if recent:
        if prev_h is not None and first_recent - prev_h - 1 > 0:
            cols.append({"kind": "gap", "n": first_recent - prev_h - 1})
        for i, (h, pool, hsh) in enumerate(recent):
            st_blk, st_status, st_root, st_tip = stale_at.get(h, (None, None, True, True))
            cols.append({"kind": "blocks", "height": h,
                         "kept": {"pool": pool, "height": h, "hash": hsh},
                         "stale": st_blk, "status": st_status,
                         "stale_root": st_root, "stale_tip": st_tip,
                         "active": i == len(recent) - 1})

    cols.reverse()   # newest on the left: a new block appears there and pushes history right

    BW, BH, D, PAD = 112, 62, 12, 34
    GAPW, LEFT, TOPY = 190, 108, 46
    ROW2 = TOPY + BH + D + 66
    xs, x = [], LEFT
    for c in cols:
        xs.append(x)
        x += (GAPW if c["kind"] == "gap" else BW + D + PAD)
    W, H = x + 46, ROW2 + BH + 52

    def box(bx, by, blk, badge=None, dead=False):
        fill = slot_of(pool_group(blk["pool"]), colormap)
        op = ' opacity=".62"' if dead else ""
        dash = ' stroke-dasharray="5 4"' if dead else ""
        g = (f'<g{op}>'
             f'<polygon points="{bx},{by} {bx+D},{by-D} {bx+BW+D},{by-D} {bx+BW},{by}" fill="{fill}"/>'
             f'<polygon points="{bx},{by} {bx+D},{by-D} {bx+BW+D},{by-D} {bx+BW},{by}" fill="#000" opacity=".18"/>'
             f'<polygon points="{bx+BW},{by} {bx+BW+D},{by-D} {bx+BW+D},{by+BH-D} {bx+BW},{by+BH}" fill="{fill}"/>'
             f'<polygon points="{bx+BW},{by} {bx+BW+D},{by-D} {bx+BW+D},{by+BH-D} {bx+BW},{by+BH}" fill="#000" opacity=".34"/>'
             f'<rect x="{bx}" y="{by}" width="{BW}" height="{BH}" fill="{fill}" '
             f'stroke="var(--card)" stroke-width="2"{dash}/>'
             f'<title>{E(blk["pool"])} at {blk["height"]}\n{E(blk.get("hash",""))}</title>'
             f'<text x="{bx+BW/2}" y="{by+BH/2+7}" class="fh" text-anchor="middle">{blk["height"]}</text>'
             f'</g>'
             f'<text x="{bx+BW/2}" y="{by+BH+20}" class="fp" text-anchor="middle">{E(blk["pool"][:17])}</text>')
        if not dead:
            g = f'<a href="{BLOCK_PAGES}/block/{int(blk["height"])}/" target="_blank" rel="noopener">{g}</a>'
        if dead:
            # the branch stops here: a stub running the way the chain grows, ending in a cross
            sx, sy = bx - 4, by + BH / 2
            g += (f'<line x1="{sx}" y1="{sy}" x2="{sx-16}" y2="{sy}" class="fedge fdead"/>'
                  f'<line x1="{sx-16}" y1="{sy-6}" x2="{sx-28}" y2="{sy+6}" class="fx"/>'
                  f'<line x1="{sx-28}" y1="{sy-6}" x2="{sx-16}" y2="{sy+6}" class="fx"/>')
        if badge:
            c = STATUS_COLOR.get(badge, "#888")
            g = (f'<rect x="{bx}" y="{by-D-22}" width="{max(64, int(8.4*len(badge)))}" height="18" '
                 f'rx="3" fill="{c}"/>'
                 f'<text x="{bx+6}" y="{by-D-7}" class="fb">{E(badge)}</text>') + g
        return g

    parts = []
    for i, c in enumerate(cols):
        bx = xs[i]
        # the parent of any column is the OLDER one, which now sits to its right
        par = cols[i+1] if i + 1 < len(cols) else None
        px = xs[i+1] if par is not None else None
        if c["kind"] == "gap":
            y = TOPY + BH / 2
            parts.append(f'<line x1="{bx}" y1="{y}" x2="{bx+GAPW}" y2="{y}" class="fedge fdash"/>'
                         f'<text x="{bx+GAPW/2}" y="{y-12}" class="fg" text-anchor="middle">'
                         f'{c["n"]} block{"s" if c["n"] != 1 else ""} hidden</text>')
            continue
        right = bx + BW + D
        if par is None:
            # history carries on past the right edge
            parts.append(f'<line x1="{right}" y1="{TOPY+BH/2}" x2="{right+26}" y2="{TOPY+BH/2}" '
                         f'class="fedge fdash"/>')
        elif par["kind"] == "blocks":
            parts.append(f'<line x1="{right}" y1="{TOPY+BH/2}" x2="{px}" y2="{TOPY+BH/2}" class="fedge"/>')
        if c["kept"]:
            parts.append(box(bx, TOPY, c["kept"], "active" if c.get("active") else None))
        if c["stale"]:
            if c.get("stale_root", True):
                # oldest block of the losing branch: it hangs off the common ancestor above
                anchor = (px if par is not None and par["kind"] == "blocks" else right + 26)
                parts.append(f'<path d="M{anchor},{TOPY+BH/2} C{anchor-26},{TOPY+BH/2} '
                             f'{right+26},{ROW2+BH/2} {right},{ROW2+BH/2}" class="fedge" fill="none"/>')
            else:
                # deeper in the branch: joins the older losing block to its right
                parts.append(f'<line x1="{right}" y1="{ROW2+BH/2}" x2="{px}" y2="{ROW2+BH/2}" '
                             f'class="fedge"/>')
            parts.append(box(bx, ROW2, c["stale"], c["status"] if c.get("stale_tip", True) else None,
                             dead=c.get("stale_tip", True)))
    if peers_at_tip and cols:
        tx = xs[0] + BW / 2
        parts.append(f'<text x="{tx}" y="{TOPY+BH+40}" class="fg" text-anchor="middle">'
                     f'{peers_at_tip} peers here</text>')
    parts.append(f'<text x="4" y="{TOPY+BH/2+5}" class="fl">kept</text>'
                 f'<text x="4" y="{ROW2+BH/2+5}" class="fl">stale</text>')
    return (f'<div class="forkscroll"><svg class="forksvg" viewBox="0 0 {W} {H}" width="{W}" '
            f'height="{H}" role="img" aria-label="block tree">{"".join(parts)}</svg></div>')


def split_watch_html(st, E):
    """One line on the Knots 29.4.2 / 29.4.3 coinbase maturity split and what has been seen of it."""
    m = MATURITY
    risk = st.get("risk", {})
    seen = risk.get("split_seen", [])
    if seen:
        x = seen[-1]
        more = f"{len(seen)} blocks refused for it, the latest " if len(seen) > 1 else ""
        got = (f"{more}block {int(x['height'])}, mined by {E(str(x.get('pool')))}, spending the coinbase of block "
               f"{int(x['coin_height'])} at depth {int(x['depth'])}.")
        ahead = risk.get("refused_ahead", {}).get(x.get("hash"))
        if ahead:
            src = " and ".join(E("peers asked directly" if s == "peers" else str(s)) for s in ahead.get("src", []))
            got += (f" Its branch reached {int(ahead['tip'])} ({src}), {int(ahead['lead'])} blocks past this "
                    f"node, at {tt(ahead['t'], 'minute')}.")
    else:
        got = "none."
    until = f" until {datetime.fromtimestamp(m.expiry, timezone.utc):%Y-%m-%d} (by median time past)" if m.expiry else " on"
    return (f'<p class="note">Watching for the Knots 29.4.2 and 29.4.3 split from block {m.first_split}: a '
            f'coinbase mined from block {m.start}{until} can be spent after 100 blocks on 29.4.2 but only after '
            f'{m.depth:,} (about {round(m.depth / 144)} days) on 29.4.3 and 29.5, whose rules this node follows. Every block this '
            f'node refuses is checked for that. Seen so far: {got}</p>')


def render_forks(sd, E, colormap, st):
    """Branches the node knows but did not build on, the pool on each side, and the peers."""
    try:
        d = json.load(open(os.path.join(sd, "chain-tips.json")))
    except Exception:
        return ""
    branches = d.get("branches", [])
    peers = [p for p in d.get("peers", []) if not p.get("error")]
    gen = E(d.get("generated", "unknown"))
    active = d.get("active") or {}
    tip = active.get("height")
    fork_h = d.get("fork_height", 961640)

    peer_html, at_tip = "", 0
    if peers:
        synced = [p.get("synced_headers") for p in peers if isinstance(p.get("synced_headers"), int)]
        at_tip = sum(1 for h in synced if h == tip)
        behind = sorted(h for h in synced if 0 <= h < tip)
        stuck = [h for h in behind if h < fork_h]
        unknown = len(peers) - len([h for h in synced if h >= 0])
        bits = [f"<strong>{len(peers)}</strong> peers", f"<strong>{at_tip}</strong> at our tip"]
        if behind:
            bits.append(f"{len(behind)} behind (lowest {min(behind)})")
        if unknown:
            bits.append(f"{unknown} not yet synced")
        stuck_note = ""
        if stuck:
            stuck_note = (f" <strong>{len(stuck)} of them sit below the fork block {fork_h}</strong>, "
                          f"so they are on the old chain and cannot follow this one.")
        peer_html = (f'<p class="note">{" &middot; ".join(bits)}. Heights are each peer’s own '
                     f'header sync, read from this node.{stuck_note}</p>')

    # what other nodes say: a crawl that asks peers directly for their headers
    crawl_html = ""
    try:
        cw = json.load(open(os.path.join(sd, "peer-crawl.json")))
    except Exception:
        cw = None
    if cw and cw.get("blake2b"):
        div = cw.get("divergent") or []
        # peers past our tip on blocks we hold: what a block this node rejected looks like
        # from here, until our side finds its own next block and the crawl calls it a split
        ahead = []
        for r in cw.get("peers") or []:
            m = re.match(r"agrees \(ahead (\d+)\)", str(r.get("verdict", "")))
            if m and int(m.group(1)) >= AHEAD_NOTE:
                ahead.append(int(m.group(1)))
        if ahead:
            crawl_html += (f'<p class="note bad"><strong>{len(ahead)} of {cw["blake2b"]} peers report a '
                           f'chain {max(ahead)} blocks past our tip {cw["our_tip"]}</strong> that this '
                           f'node has not accepted. If a branch above is marked invalid, those '
                           f'peers are following a block this node rejected.</p>')
        if div:
            worst = min(d.get("at_height", 0) for d in div)
            far = max((d.get("their_tip") or 0) for d in div)
            lead = f' Their chain reaches height {far}, {far - cw["our_tip"]:+d} against ours.' if far else ""
            crawl_html += (f'<p class="note bad"><strong>{len(div)} of {cw["blake2b"]} peers on '
                          f'this chain report a different block</strong>, earliest at height '
                          f'{worst}. That is a split, not a stale block: those nodes are '
                          f'building on something this node does not have.{lead}</p>')
        else:
            crawl_html += (f'<p class="note"><strong>{cw["agree"]} of {cw["blake2b"]}</strong> peers '
                          f'asked directly returned the same blocks we hold, up to height '
                          f'{cw["our_tip"]}, and none reported a different one. Asked '
                          f'{cw["asked"]} addresses, {cw["answered"]} answered, '
                          f'{cw["answered"] - cw["blake2b"]} '
                          f'{"was" if cw["answered"] - cw["blake2b"] == 1 else "were"} on the '
                          f'legacy chain. '
                          f'Checked {E(cw.get("generated", "?"))}.</p>')

    # the live end of the chain, from the blocks this page already tracks
    blocks = st.get("blocks", {})
    chain = st.get("chain", {})
    recent = []
    if blocks:
        top = max(int(k) for k in blocks)
        for h in range(top - 5, top + 1):
            b = blocks.get(str(h))
            if b:
                recent.append((h, b.get("pool", "unknown"), chain.get(str(h), "")))

    split_html = split_watch_html(st, E)
    if not branches and not recent:
        return (f'<h2>Competing branches</h2>\n{split_html}{peer_html}{crawl_html}<p class="note">No branch other '
                f'than the one this node is building on has appeared since the fork block. '
                f'Checked {gen}.</p>\n')

    click = f" Click a block on the kept chain to open it on {BLOCK_PAGES_NAME}."
    lost_by = {}
    for br in branches:
        for blk in br["lost"]:
            lost_by[blk["pool"]] = lost_by.get(blk["pool"], 0) + 1
    rows = "".join(f'<tr><td>{E(p)}</td><td class=n>{n}</td></tr>'
                   for p, n in sorted(lost_by.items(), key=lambda kv: -kv[1])[:8])
    legend = " ".join(f'<span class="fkey" style="background:{c}">{k}</span>'
                      for k, c in STATUS_COLOR.items() if k != "headers-only")

    return (f'<h2>Competing branches</h2>\n{split_html}{peer_html}{crawl_html}'
            f'<p class="note"><strong>{len(branches)}</strong> heights have been contested since the '
            f'fork block: two miners solved the same height and this node kept one of them. Nearly all '
            f'resolved in a single block and never became a reorg, which is why the reorg counters above '
            f'read zero. The kept chain runs along the top and carries on; a branch that lost stops at '
            f'the height it contested, marked with a cross. The right-hand end is the live chain, one '
            f'box per block, so a new fork would appear there first.{click} Checked {gen}.</p>'
            f'<p class="note">{legend}</p>'
            f'{fork_dag(branches, active, colormap, at_tip, E, recent)}'
            f'<div class="wrap"><table class="stack">'
            f'<tr><th>Pool whose block was discarded</th><th class=n>Times</th></tr>{rows}</table></div>\n')


def render_survey(sd, E, tiers=None):
    """The endpoint survey section. Absent file renders nothing at all. tiers maps a pool
    label to its Choosing-a-pool row, so both tables call the pool's path the same thing."""
    tiers = tiers or {}

    def iso_t(v):
        try:
            return datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        except Exception:
            return None
    try:
        sv = json.load(open(os.path.join(sd, "pool-survey.json")))
    except Exception:
        return ""
    rows = ""
    shown = 0
    omitted = 0
    for r in sv.get("pools", []):
        oc = r.get("onchain") or {}
        share = oc.get("share_pct")
        probed = [e for e in r.get("endpoints", []) if e.get("probed_at")]
        if not probed and (share or 0) < 1:
            omitted += 1
            continue
        shown += 1
        kind = r.get("kind", "pool")
        if kind != "pool" and not probed:
            eps = '<span class=note>%s</span>' % E({
                "individual": "individual miner, not a pool with a public endpoint",
                "marketplace": "hashrate marketplace, routes work to other pools",
                "category": "label covers many independent miners, not one operator",
            }.get(kind, "no endpoint recorded yet"))
        elif probed:
            eps = "<br>".join(
                f'<span class=mono>{E(e["endpoint"])}</span> {E(e.get("verdict", "-"))}'
                + (f' &middot; {E(e["software"])}' if e.get("software") not in (None, "-", "unknown", "unparsed") else "")
                + (' <span class=note>(named on another site)</span>' if e.get("third_party")
                   else ' <span class=note>(from the site)</span>' if e.get("discovered") else "")
                for e in probed)
        else:
            eps = '<span class=note>no endpoint recorded yet</span>'
        sw = ", ".join(E(x) for x in r.get("software", [])) or "-"
        cls = {"D": "DATUM gateway, pool upstream", "G": "stand-alone gateway or pool stratum", "O": "other software"}.get(oc.get("class_majority"), "-")
        cons = r.get("consistency", "-")
        klass = " class=note" if cons == "not testable" else ""
        x = tiers.get(r["label"])
        if x:
            tag_cls = {0: "ok", 1: "warn", 2: "bad", 3: "note"}[x["tier"]]
            n_sv1 = len(x.get("sv1_work") or [])
            path = f'<span class="{tag_cls}">{E(x["tier_label"])}</span>' + (
                f'<br><span class=note>{n_sv1} stratum port{"s" if n_sv1 != 1 else ""} handing out work</span>' if n_sv1 else "")
        elif kind != "pool":
            path = '<span class=note>-</span>'
        else:
            path = '<span class=note>not in the table above</span>'
        dstat = r.get("datum") or ""
        dshort = next((short for k, short in DATUM_SHORT if dstat.startswith(k)), dstat or "-")
        dcell = tipped(dshort, dstat, DATUM_CLASS.get(dshort, "")) if dstat else "-"
        t_chk = iso_t(((r.get("datum_check") or {}).get("checked_at")) or "")
        if t_chk and (r.get("datum_check") or {}).get("result") in ("verified", "failed"):
            dcell += f'<br><span class=note>{tt(t_chk, "short")}</span>'
        rows += (f'<tr><td>{E(r["label"])}</td><td class=n>{share if share is not None else "-"}</td><td>{path}</td>'
                 f'<td>{eps}</td><td>{sw}</td><td>{dcell}</td><td>{cls}</td>'
                 f'<td>{tipped(*payout_class(oc.get("median_outputs"), oc.get("dominant_script_pct"), kind, own_from_survey(oc))[1:])}</td>'
                 f'<td{klass} title="{E(r.get("consistency_why",""))}">{E(cons)}</td></tr>')
    if not rows:
        return ""
    shared = sv.get("shared_templates") or {}
    shared_note = ""
    if shared:
        groups = "; ".join(", ".join(E(l) for l in v) for v in shared.values())
        shared_note = (" <strong>Two labels handed out the same block template in one probe: "
                       f"{groups}.</strong> That means one machine built the work for both.")
    stamps = sorted(e["probed_at"] for r in sv.get("pools", [])
                    for e in r.get("endpoints", []) if e.get("probed_at"))
    gen = E(stamps[-1] if stamps else sv.get("generated", "unknown"))
    return f"""
<h2>What each pool runs</h2>
<p class="note">Measured by connecting to each pool's own advertised endpoint and sending one
Stratum v1 <span class=mono>mining.subscribe</span> with no credentials, then naming the server by
matching its reply against each project's source code. A port that answers without a job is also sent
one <span class=mono>mining.authorize</span> with a throwaway worker; no share is ever submitted.
Endpoints last probed {gen}. A pool may offer several protocols at once, so this records what an
endpoint speaks, not how any particular block was built.
{omitted} smaller pools with no endpoint on file are not listed.{shared_note}</p>
<div class="wrap"><table class="stack wide dense">
<tr><th>Pool</th><th class=n>Share</th>{th("Path offered", "survey_path")}<th>Endpoints probed</th><th>Server software</th><th>DATUM</th>{th("Template built by", "builder")}<th>Coinbase payout</th><th>Consistency</th></tr>
{rows}
</table></div>
<p class="note"><strong>Path offered</strong> is the same reading as the Choosing a pool table above: DATUM only
when no stratum port on file handed out work for this chain this hour, otherwise which of the two paths the
pool takes; a pool whose blocks are all built through DATUM gateways can still take stratum hashrate,
because its own public gateways build blocks the same way a miner's does. <strong>Server software</strong> is named by matching the subscribe reply to the
source of datum_gateway, miningcore, node-stratum-pool, ckpool and public-pool; each of those
writes a distinguishable reply. <strong>DATUM</strong> records what was found, and absence from a
web page is not evidence that a service does not exist. <strong>Consistency</strong> compares a
pool's on-chain claim with what its endpoint actually does. <em>Not testable</em> is the ordinary
state and is not a criticism. A mismatch is recorded only when a DATUM handshake against a
published endpoint fails while the pool's blocks claim a DATUM upstream, or when a pool's signed
DATUM payout script is not the script its blocks actually pay.</p>
"""


def reversal_odds(q, z):
    """Probability that a miner holding share q of the hashrate catches up from z blocks
    behind: the Bitcoin whitepaper's formula with Poisson attacker progress."""
    if q <= 0 or z <= 0:
        return 0.0 if z > 0 else 1.0
    if q >= 0.5:
        return 1.0
    p = 1 - q
    lam = z * q / p
    r = q / p
    s = 0.0
    for k in range(z + 1):
        s += math.exp(-lam + k * math.log(lam) - math.lgamma(k + 1)) * (1 - r ** (z - k))
    return max(0.0, min(1.0, 1 - s))


def confirmations_for(q, p_max):
    """Smallest confirmation count with reversal odds under p_max; None at or above half."""
    if q >= 0.5:
        return None
    for z in list(range(1, 61)) + list(range(70, 601, 10)):
        if reversal_odds(q, z) < p_max:
            return z
    return None


def largest_pool(records, now, window):
    """(label, count, total) over (label, time) records inside the window."""
    counts = {}
    for label, t in records:
        if now - t <= window:
            counts[label] = counts.get(label, 0) + 1
    total = sum(counts.values())
    if not total:
        return None, 0, 0
    label = max(counts, key=counts.get)
    return label, counts[label], total


def read_reorgs(sd, since, extra=()):
    """Reorg events on file since a time, plus any from the current run."""
    out = []
    try:
        with open(os.path.join(sd, "events.jsonl")) as f:
            for line in f:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("type") == "reorg" and e.get("_t", 0) >= since:
                    out.append(e)
    except OSError:
        pass
    out += [e for e in extra if e.get("type") == "reorg"]
    return out


def risk_metrics(sd, st, now, events=(), rw=None):
    """The numbers behind the concentration alerts and the risk section. rw is the reward
    index when the caller has one; it supplies the prior week's unattributed share."""
    blocks = [(b["pool"], b["time"], int(h)) for h, b in st.get("blocks", {}).items() if b.get("time")]
    kinds = survey_kinds(sd)
    day = [p for p, t, _ in blocks if now - t <= 86400]
    un = [p for p in day if unattributed(p, kinds)]
    base_n = base_t = 0
    if rw is not None:
        for c in rw.d.get("coinbases", {}).values():
            if 86400 < now - c.get("t", 0) <= 8 * 86400:
                base_t += 1
                base_n += unattributed(c.get("label", ""), kinds)
    label6, n6, t6 = largest_pool(((p, t) for p, t, _ in blocks), now, 6 * 3600)
    recent = [h for _, t, h in blocks if now - t <= 6 * 3600]
    base = [h for _, t, h in blocks if 6 * 3600 < now - t <= 30 * 3600]
    oldest = min((t for _, t, _ in blocks), default=now)
    pace_ok = (now - oldest) >= 24 * 3600 and len(base) >= 40 and not any(h % 2016 == 0 for h in recent + base)
    wins = {}
    for e in read_reorgs(sd, now - 86400, events):
        if e.get("depth") == 1 and e.get("new") and e.get("old"):
            w, lost = e["new"][0].get("pool"), e["old"][0].get("pool")
            if w and w != lost:
                wins[w] = wins.get(w, 0) + 1
    return {"share6": {"pool": label6, "blocks": n6, "of": t6, "share": (n6 / t6) if t6 else None},
            "pace": {"blocks_6h": len(recent), "expected_6h": round(len(base) / 4, 1) if base else None,
                     "ratio": (len(recent) / (len(base) / 4)) if base else None, "checked": pace_ok},
            "wins24": wins,
            "unattributed": {"blocks": len(un), "of": len(day), "share": (len(un) / len(day)) if day else None,
                             "labels": len(set(un)), "baseline_share": (base_n / base_t) if base_t else None,
                             "baseline_days": 7 if base_t else None}}


def concentration_checks(sd, st, events, now, rw=None):
    """Four early warnings, each repeated at most once per window per pool."""
    m = risk_metrics(sd, st, now, events, rw)
    risk = st.setdefault("risk", {})
    s6 = m["share6"]
    if s6["of"] >= SHARE_MIN_BLOCKS and s6["share"] >= SHARE_ALERT:
        if now - risk.setdefault("share_alerted", {}).get(s6["pool"], 0) >= 6 * 3600:
            risk["share_alerted"][s6["pool"]] = now
            events.append({"type": "pool_share_high", "level": "ALERT", "pool": s6["pool"], "blocks": s6["blocks"],
                           "of": s6["of"], "share": round(100 * s6["share"], 1), "hours": 6})
    pc = m["pace"]
    if pc["checked"] and (pc["ratio"] <= RATE_LOW or pc["ratio"] >= RATE_HIGH):
        if now - risk.get("rate_alerted", 0) >= 6 * 3600:
            risk["rate_alerted"] = now
            events.append({"type": "block_rate_step", "level": "ALERT", "blocks_6h": pc["blocks_6h"],
                           "expected_6h": pc["expected_6h"], "ratio": round(pc["ratio"], 2)})
    for w, c in m["wins24"].items():
        if c >= ORPHAN_WINS and now - risk.setdefault("orphan_alerted", {}).get(w, 0) >= 86400:
            risk["orphan_alerted"][w] = now
            events.append({"type": "orphan_wins", "level": "ALERT", "pool": w, "wins": c, "hours": 24})
    u = m["unattributed"]
    if u["of"] >= UNATTRIBUTED_MIN_BLOCKS and u["share"] >= UNATTRIBUTED_ALERT:
        if now - risk.get("unattributed_alerted", 0) >= 86400:
            risk["unattributed_alerted"] = now
            events.append({"type": "unattributed_share", "level": "ALERT", "blocks": u["blocks"], "of": u["of"],
                           "share": round(100 * u["share"], 1), "labels": u["labels"], "hours": 24,
                           "baseline_share": round(100 * u["baseline_share"], 1) if u["baseline_share"] is not None else None})
    return m


def one_line(s, cap=80):
    """Text from the chain or a peer, made safe for a one-line alert: printable ASCII only."""
    return re.sub(r"[^\x20-\x7e]", " ", str(s))[:cap]


def plain_line(s):
    """An alert line as it goes to the mail and the log. Pool names from the pools list reach
    these lines; C0 and C1 controls (LF, CR, ESC, NEL) and the Unicode line and paragraph
    separators become spaces, so a name can neither start a line of its own that looks like
    an alert nor send a terminal escape to whoever reads the log. So do lone surrogates
    (JSON allows "\\ud800"), which a strict UTF-8 write refuses."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]", " ", s)


def mtp_of(rest, blockhash):
    """Median time past of a block. REST serves headers only on the active chain; off it, the
    block's own record carries the same field, for any block whose data the node holds."""
    hd = rest.json(f"headers/1/{blockhash}.json")
    return hd[0]["mediantime"] if hd else rest.block_notx(blockhash)["mediantime"]


def refused_branch_blocks(rest, br, cap=144):
    """(height, hash, parent hash) of each block on an invalid branch whose data the node holds,
    oldest first. REST serves no headers off the active chain, so this walks block records
    down from the oldest held block chain-tips.json names (it keeps the newest dozen)."""
    fork_h = br["tip_height"] - br["branchlen"]
    held = sorted((b for b in br.get("lost", []) if b.get("ntx") is not None and b.get("hash")),
                  key=lambda b: b["height"])
    out, h = [], held[0]["hash"] if held else br.get("tip_hash")
    while h and len(out) < cap:
        b = rest.block_notx(h)
        if not b or b["height"] <= fork_h:
            break
        out.append((b["height"], h, b.get("previousblockhash")))
        h = b.get("previousblockhash")
    out.reverse()
    for b in held[1:]:
        if not out or b["height"] != out[-1][0] + 1:
            break
        out.append((b["height"], b["hash"], out[-1][1]))
    return out


def maturity_diagnosis(rest, rw, br, pools=None):
    """Whether this node refused a branch for the Knots 29.4.3 coinbase maturity rule. Reads
    the branch oldest first over REST (the node serves a refused block it holds) and stops at
    the first block that spends a coinbase earlier than 29.4.3 allows. Returns None when no
    block fails that rule, or when the early spend also fails 29.4.2's rule, since then both
    versions refuse it and it is not the split."""
    rule = MATURITY
    cbs = rw.d["coinbases"] if rw is not None else {}
    fork_h = br["tip_height"] - br["branchlen"]
    # The reward index covers the active chain to its tip; without it, or behind the fork point,
    # ask the node's transaction index, a bounded number of times.
    use_tx = rw is None or (rw.d.get("scanned_to") or 0) < fork_h
    lookups = [3000]
    side = {}   # coinbases mined on the branch itself: txid -> (height, parent hash)

    def origin(txid):
        if txid in side:
            return side[txid] + ("this branch",)
        if txid in cbs:
            return cbs[txid]["h"], None, cbs[txid]["label"]
        if not use_tx or lookups[0] <= 0:
            return None
        lookups[0] -= 1
        tx = rest.tx(txid)
        if not tx or "coinbase" not in (tx.get("vin") or [{}])[0] or not tx.get("blockhash"):
            return None
        h = rest.json(f"headers/1/{tx['blockhash']}.json")[0]["height"]
        return h, None, describe_block(rest, pools, h, tx["blockhash"])["pool"] if pools else "unknown"

    mtps = {}

    def parent_mtp(coin_h, coin_parent):
        # one REST read per coinbase height; after the expiry every early input needs one
        if (coin_h, coin_parent) not in mtps:
            mtps[coin_h, coin_parent] = mtp_of(rest, coin_parent or rest.hash_at(coin_h - 1))
        return mtps[coin_h, coin_parent]

    for height, bh, prev in refused_branch_blocks(rest, br):
        try:
            raw = rest.block_raw(bh)
        except urllib.error.HTTPError as e:
            if e.code == 404:   # no block data: the node never validated past here
                return None
            raise               # a failed call: the caller tries again on a later run
        try:
            txs = parse_block(raw)
        except Exception:  # noqa: BLE001 - served data this parser cannot read
            return None
        # Coverage keys on the coinbase block's parent MTP along the spending branch; while the
        # refused block's own parent is short of the expiry, every earlier block is too.
        all_covered = rule.expiry is None or parent_mtp(height, prev) < rule.expiry
        early = []
        for tx in txs:
            if tx["coinbase"]:
                side[tx["txid"]] = (height, prev)
                continue
            for p, n in tx["vin"]:
                o = origin(p)
                if o is None:
                    continue
                coin_h, coin_parent, label = o
                covered = all_covered or rule.covered(parent_mtp(coin_h, coin_parent))
                depth, need = height - coin_h, rule.need(coin_h, height, covered)
                if depth < need:
                    early.append({"coin_height": coin_h, "coin_txid": p, "vout": n, "coin_pool": label,
                                  "depth": depth, "need": need, "need_2942": rule.need_2942(coin_h, height)})
        if not early:
            continue
        if any(x["depth"] < x["need_2942"] for x in early):
            return None
        early.sort(key=lambda x: (x["depth"], x["coin_height"]))
        pool = next((b.get("pool") for b in br.get("lost", []) if b.get("hash") == bh), None)
        if pool is None:
            pool = describe_block(rest, pools, height, bh)["pool"] if pools else "unknown"
        return dict(early[0], height=height, hash=bh, pool=pool, more=len(early) - 1)
    return None


def competing_branch_checks(sd, st, events, now, rest=None, rw=None, pool_list=None):
    """A rival chain being built alongside ours. chain-tips.py writes every branch the node
    knows about once a minute; a branch that is long and close to our tip, or ahead of it in
    headers we have not validated, is what a reorg looks like before it happens. Alert once
    per fork point, again when the branch has grown by three blocks or after 30 minutes."""
    try:
        with open(os.path.join(sd, "chain-tips.json")) as f:
            d = json.load(f)
    except Exception:  # noqa: BLE001 - no tips file yet, or a half-written one
        return
    active = d.get("active") or {}
    H = active.get("height")
    if H is None:
        return
    seen = st.setdefault("risk", {}).setdefault("branch_alerted", {})
    bad = st["risk"].setdefault("invalid_alerted", [])
    # Refused tips whose maturity check failed on a node call, with the runs left to try it
    # again. The plain alert went out on the first look; a retry that finds the split sends
    # the maturity alert after it.
    retry = st["risk"].setdefault("maturity_retry", {})
    invalid_now = set()
    for br in d.get("branches", []):
        if br.get("status") == "invalid":
            # A block this node refused to connect: whoever mined it is on other consensus
            # rules. Alert once per block; the tip stays in getchaintips for good.
            th = br.get("tip_hash")
            invalid_now.add(th)
            again = th in retry
            if th in bad and not again:
                continue
            if not again:
                bad.append(th)
            pools = {}
            for b in br.get("lost", []):
                pools[b.get("pool") or "?"] = pools.get(b.get("pool") or "?", 0) + 1
            ev = {"type": "invalid_block", "level": "ALERT", "height": br["tip_height"],
                  "hash": br.get("tip_hash") or "", "active_height": H, "pools": pools}
            diag = None
            if rest is not None:
                try:
                    diag = maturity_diagnosis(rest, rw, br, pool_list)
                    retry.pop(th, None)
                except Exception as e:  # noqa: BLE001 - the plain alert now, retried on later runs
                    left = retry.get(th, MATURITY_RETRIES + 1) - 1
                    if left > 0:
                        retry[th] = left
                    else:
                        retry.pop(th, None)
                    print(f"{ts()} maturity check of {th} failed, {left} retries left: {e}")
            if diag and diag["hash"] in {x.get("hash") for x in st["risk"].get("split_seen", [])}:
                continue   # a second invalid tip above a refused block already reported
            if diag:
                ev.update(height=diag["height"], hash=diag["hash"],
                          maturity={k: diag[k] for k in ("pool", "coin_height", "coin_txid", "vout", "coin_pool",
                                                         "depth", "need", "need_2942", "more")})
                st["risk"].setdefault("split_seen", []).append(
                    {"height": diag["height"], "hash": diag["hash"], "pool": diag["pool"],
                     "coin_height": diag["coin_height"], "depth": diag["depth"], "t": now})
            elif again:
                continue   # a retry with nothing new: the plain alert went out on the first look
            events.append(ev)
            continue
        if br.get("status") == "active" or br.get("branchlen", 0) < BRANCH_ALERT_LEN:
            continue
        if H - br["tip_height"] > BRANCH_ALERT_GAP:
            continue
        key = str(br["forked_at"])
        prev = seen.get(key)
        if prev and br["branchlen"] < prev["len"] + 3 and now - prev["t"] < 1800:
            continue
        seen[key] = {"len": br["branchlen"], "t": now}
        pools = {}
        for b in br.get("lost", []):
            pools[b.get("pool") or "?"] = pools.get(b.get("pool") or "?", 0) + 1
        events.append({"type": "competing_branch", "level": "ALERT", "forked_at": br["forked_at"],
                       "branchlen": br["branchlen"], "tip_height": br["tip_height"], "active_height": H,
                       "status": br.get("status"), "tip_hash": br.get("tip_hash"),
                       "pools": dict(sorted(pools.items(), key=lambda kv: -kv[1])[:3])})
    for key in [k for k, v in seen.items() if now - v["t"] > 86400]:
        del seen[key]
    for key in [k for k in retry if k not in invalid_now]:
        del retry[key]


def agent_counts(peers):
    """Peers' node versions, cut to the Satoshi:x.y.z number so peer text never reaches an alert."""
    out = {}
    for r in peers:
        m = re.search(r"Satoshi:(\d{1,3}(?:\.\d{1,3}){1,2})", str(r.get("user_agent") or ""))
        k = m.group(1) if m else "other"
        out[k] = out.get(k, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


def refused_branch_checks(sd, st, events, now, explorer=""):
    """Whether a branch this node refused is outgrowing ours. The node drops headers built on a
    refused block, so getchaintips never shows that branch grow; the views come from outside:
    the explorer's chain, and peers asked directly by peer-crawl.py. A view counts only when it
    carries the refused block itself, by hash, so a node that is merely behind, or a branch
    refused long ago, raises nothing. Alert when that chain is MAJORITY_LEAD blocks past our
    tip, again when peers show it three blocks longer, or after 30 minutes if it has grown at all."""
    H = st.get("tip_height")
    try:
        with open(os.path.join(sd, "chain-tips.json")) as f:
            d = json.load(f)
    except Exception:  # noqa: BLE001 - no tips file yet, or a half-written one
        return
    risk = st.setdefault("risk", {})
    split = {x.get("hash"): x.get("height") for x in risk.get("split_seen", [])}
    # Every block of each invalid branch, so a view that holds any of them links to the branch.
    # A branch is named by the block the maturity check found, else by its oldest block here.
    refused, name = {}, {}
    for br in d.get("branches", []):
        if br.get("status") == "invalid":
            blocks = {b.get("hash"): b.get("height") for b in br.get("lost", []) + [
                {"hash": br.get("tip_hash"), "height": br.get("tip_height")}]
                if isinstance(b.get("hash"), str) and isinstance(b.get("height"), int)}
            if not blocks:
                continue
            key = next((h for h in blocks if h in split), min(blocks, key=blocks.get))
            name[key] = blocks[key]
            refused.update({h: (ht, key) for h, ht in blocks.items()})
    if not isinstance(H, int) or not refused:
        return
    views = {}
    etip = st.get("explorer_tip")
    if explorer and not st.get("explorer_fail_runs") and isinstance(etip, int) and etip - H >= MAJORITY_LEAD:
        # Only while the explorer is ahead, and only the four latest refused heights it covers.
        base = explorer.rstrip("/")
        for h in sorted({h for h, _ in refused.values() if H - 2016 < h <= etip}, reverse=True)[:4]:
            try:
                eh = http_get(f"{base}/api/block-height/{h}", timeout=15, retries=1).decode().strip()
            except Exception:  # noqa: BLE001
                continue
            if refused.get(eh, (None,))[0] == h:
                views.setdefault(refused[eh][1], {})["explorer"] = {"name": urllib.parse.urlparse(base).netloc or base,
                                                                   "tip": etip}
    try:
        with open(os.path.join(sd, "peer-crawl.json")) as f:
            cw = json.load(f)
        crawl_t = datetime.strptime(cw["generated"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except Exception:  # noqa: BLE001
        cw, crawl_t = None, 0
    if cw and now - crawl_t <= 15 * 60:   # the crawl runs every 5 minutes; older is a stopped crawl
        on = {}
        for r in cw.get("peers") or []:
            link = r.get("on_refused") or {}
            # the same set peer-crawl's blake2b count covers, so n of m compares like with like
            if (r.get("blake2b") and link.get("work_checked") is True
                    and refused.get(link.get("hash"), (None,))[0] == link.get("height")
                    and isinstance(r.get("their_tip"), int)):
                on.setdefault(refused[link["hash"]][1], []).append(r)
        for hsh, rs in on.items():
            views.setdefault(hsh, {})["peers"] = {"n": len(rs), "of": cw.get("blake2b"), "at": cw["generated"],
                                                 "best": max(r["their_tip"] for r in rs), "agents": agent_counts(rs)}
    seen = risk.setdefault("refused_ahead", {})
    for hsh, v in views.items():
        best = max(([v["explorer"]["tip"]] if "explorer" in v else []) + ([v["peers"]["best"]] if "peers" in v else []))
        if best - H < MAJORITY_LEAD:
            continue
        # Peers' headers are checked for work and the explorer's tip is not, so only growth peers
        # show re-alerts on three blocks; growth only the explorer reports waits the 30 minutes.
        ptip = v["peers"]["best"] if "peers" in v else None
        prev = seen.get(hsh)
        if prev and not (ptip is not None and ptip >= (prev.get("peer_tip") or 0) + 3) and not (
                now - prev["t"] >= 1800 and best > prev["tip"]):
            continue
        seen[hsh] = {"tip": best, "peer_tip": ptip, "t": now, "height": name[hsh], "lead": best - H,
                     "src": ([v["explorer"]["name"]] if "explorer" in v else []) + (["peers"] if "peers" in v else [])}
        events.append(dict(v, type="refused_branch_ahead", level="ALERT", height=name[hsh], hash=hsh,
                           active_height=H, best=best, lead=best - H, split=hsh in split))
    for key in [k for k, x in seen.items() if now - x["t"] > 7 * 86400]:
        del seen[key]


def render_risk(sd, st, rw, E, now):
    """The reversal-risk section: the largest pool's share turned into confirmation counts,
    the reference table, and the state of the three checks."""
    blocks = [(b["pool"], b["time"]) for b in st.get("blocks", {}).values() if b.get("time")]
    l24, n24, t24 = largest_pool(blocks, now, 86400)
    if rw is not None:
        cbs = [(c["label"], c["t"]) for c in rw.d["coinbases"].values()]
        l3, n3, t3 = largest_pool(cbs, now, 3 * 86400)
    else:
        l3, n3, t3 = None, 0, 0
    q24 = n24 / t24 if t24 else None
    q3 = n3 / t3 if t3 else None
    q = q3 if q3 is not None else q24
    if q is None:
        return "", None
    who = l3 if q3 is not None else l24
    z1, z01 = confirmations_for(q, 0.01), confirmations_for(q, 0.001)
    over = (q24 or 0) >= 0.5 or (q3 or 0) >= 0.5
    zs = (6, 12, 30, 60, 100)
    rows = [(f"{E(who)} now, {100 * q:.1f}%", q)] + [(f"a pool at {int(100 * x)}%", x) for x in (0.40, 0.45, 0.49)]
    table = "".join(f"<tr><td>{name}</td>" + "".join(f"<td class=n>{100 * reversal_odds(x, z):.1f}%</td>" for z in zs) + "</tr>"
                    for name, x in rows)
    m = risk_metrics(sd, st, now, (), rw)
    s6, pc, u = m["share6"], m["pace"], m["unattributed"]
    wins = ", ".join(f"{E(k)} {v}" for k, v in sorted(m["wins24"].items(), key=lambda kv: -kv[1])) or "none"
    risk = st.get("risk", {})
    last = max(list(risk.get("share_alerted", {}).values()) + list(risk.get("orphan_alerted", {}).values())
               + [risk.get("rate_alerted", 0), risk.get("unattributed_alerted", 0)])
    conf_line = ("<strong>No confirmation count is safe while one pool holds half the hashrate.</strong>" if over
                 else f"Confirmations for reversal odds under one percent at that share: <strong>{z1}</strong>; under a tenth of a percent: <strong>{z01}</strong>.")
    feed = {"largest_pool": {"pool_24h": l24, "share_24h": round(100 * q24, 1) if q24 is not None else None,
                             "pool_3d": l3, "share_3d": round(100 * q3, 1) if q3 is not None else None},
            "confirmations": {"under_1pct": z1, "under_0_1pct": z01, "share_used": round(100 * q, 1), "over_half": over},
            "table": {name: {str(z): round(100 * reversal_odds(x, z), 2) for z in zs} for name, x in
                      [("largest_pool", q), ("40", 0.40), ("45", 0.45), ("49", 0.49)]},
            "monitoring": {"share_6h": {"pool": s6["pool"], "blocks": s6["blocks"], "of": s6["of"],
                                        "share": round(100 * s6["share"], 1) if s6["share"] is not None else None, "alert_at": 100 * SHARE_ALERT},
                           "pace": {"blocks_6h": pc["blocks_6h"], "expected_6h": pc["expected_6h"],
                                    "ratio": round(pc["ratio"], 2) if pc["ratio"] is not None else None,
                                    "checked": pc["checked"], "alert_under": RATE_LOW, "alert_over": RATE_HIGH},
                           "depth1_wins_24h": m["wins24"], "alert_at_wins": ORPHAN_WINS,
                           "unattributed_24h": {"blocks": u["blocks"], "of": u["of"], "labels": u["labels"],
                                                "share": round(100 * u["share"], 1) if u["share"] is not None else None,
                                                "prior_week_share": round(100 * u["baseline_share"], 1) if u["baseline_share"] is not None else None,
                                                "alert_at": 100 * UNATTRIBUTED_ALERT, "min_blocks": UNATTRIBUTED_MIN_BLOCKS},
                           "last_alert": int(last) if last else None}}
    html_out = f"""
<h2 id="risk">Reversal risk</h2>
<p class="note"><strong>Why this is here.</strong> This page exists because one pool at or above half the hashrate can
rewrite recent history. Short of half, a large pool can still reverse a payment: it mines a private chain from the
moment the payment is made and releases it once it is longer than the public one, which succeeds with a probability
set by its share and by how many blocks the public chain has added since. The table turns the largest pool's share of
recent blocks into that probability after a given number of confirmations, using the formula from the Bitcoin
whitepaper. It assumes the whole pool acts as one attacker, which is the operator's decision and not the hashers',
and that no other hashrate joins in. Anyone accepting this chain's coins can read a confirmation count off it. It
updates with every block, and the checks under it are meant to fire before a share reaches half. One of them watches
the blocks no pool name claims, because a pool can hide its size by paying each of its miners at a separate solo
address; its own share then never moves, and only that unclaimed share does.</p>
<div class="cards">
<div class="card"><div class="k">{tipped("Largest pool, 24 h", TIPS["risk_share"])}</div><div class="v">{E(l24 or "-")}<br>{f"{100 * q24:.1f}% ({n24} of {t24})" if q24 is not None else "-"}</div></div>
<div class="card"><div class="k">{tipped("Largest pool, 3 d", TIPS["risk_share"])}</div><div class="v">{E(l3 or "-")}<br>{f"{100 * q3:.1f}% ({n3} of {t3})" if q3 is not None else "not indexed"}</div></div>
<div class="card"><div class="k">{tipped("Confirmations", TIPS["risk_confs"])}</div><div class="v">{("none safe" if over else f"{z1} for under 1%<br>{z01} for under 0.1%")}</div></div>
</div>
<p class="note">{conf_line}</p>
<div class="wrap"><table class="stack dense">
<tr>{th("Reversal odds after", "risk_table")}{"".join(f"<th class=n>{z} confs</th>" for z in zs)}</tr>
{table}
</table></div>
<p class="note"><strong>{tipped("Checks running now.", TIPS["risk_monitor"])}</strong>
Share of the last 6 hours: {E(s6["pool"] or "-")} {f"{100 * s6['share']:.0f}% ({s6['blocks']} of {s6['of']})" if s6["share"] is not None else "-"}, alert at {int(100 * SHARE_ALERT)}%.
Pace: {pc["blocks_6h"]} blocks in 6 hours against {pc["expected_6h"] if pc["expected_6h"] is not None else "-"} expected from the prior day{"" if pc["checked"] else " (not checked: window too short or a retarget inside it)"}, alert under {int(100 * RATE_LOW)}% or over {int(100 * RATE_HIGH)}%.
Depth-1 reorgs won against other pools in 24 hours: {wins}, alert at {ORPHAN_WINS}.
Blocks no pool name claims, 24 hours: {f"{100 * u['share']:.0f}% ({u['blocks']} of {u['of']}, {u['labels']} solo, unknown or category labels)" if u["share"] is not None else "-"}{f", prior week {100 * u['baseline_share']:.0f}%" if u["baseline_share"] is not None else ""}, alert at {int(100 * UNATTRIBUTED_ALERT)}%.
Last concentration alert: {tt(last) if last else "none"}. The same numbers are in <a href="risk.json">risk.json</a>.</p>
"""
    return html_out, feed


def week_counts(rw, now):
    """Blocks per label in the last 7 days by header time, and the total."""
    week = {}
    for c in rw.d["coinbases"].values():
        if now - c["t"] <= 7 * 86400:
            week[c["label"]] = week.get(c["label"], 0) + 1
    return week, sum(week.values())


# The survey's status string starts with one of these; the short form is what the
# table shows. Order matters: a longer prefix must come before a shorter one.
DATUM_SHORT = (
    ("yes, handshake verified", "yes, verified"),
    ("yes, verified earlier", "verified earlier, failing now"),
    ("yes, pubkey and endpoint published, handshake failed", "published, handshake failing"),
    ("yes", "yes"),
    ("endpoint published", "endpoint published, no pubkey"),
    ("DATUM mining documented", "documented, no host published"),
    ("no DATUM", "none offered"),
)
DATUM_AVAILABLE = ("yes, verified", "verified earlier, failing now", "published, handshake failing", "yes",
                   "endpoint published, no pubkey", "documented, no host published")
DATUM_CLASS = {"yes, verified": "ok", "verified earlier, failing now": "warn", "published, handshake failing": "warn"}


def canary_results(sd, rw):
    """What happened to each canary address, keyed by (pool, path).

    canaries.json in the state directory lists our own small miners, one fresh address
    each: [{"address_spk": <hex scriptPubKey>, "pool": <label>, "path": "sv1"|"datum",
    "from": <unix time>, "to": <unix time or null>, "note": ""}]. The address itself is
    never rendered. A canary is paid in the coinbase when its script appears in one of the
    pool's coinbases after it started, and paid later when a transaction that spent the
    pool's coinbase paid it; the reward index records both."""
    try:
        canaries = json.load(open(os.path.join(sd, "canaries.json")))
    except Exception:
        return {}
    res = {}
    for k in canaries:
        spk = (k.get("address_spk") or "").lower()
        if not spk or not k.get("pool"):
            continue
        key = (k["pool"], k.get("path", "sv1"))
        start, end = k.get("from") or 0, k.get("to")
        hit = None
        for c in rw.d["coinbases"].values():
            if c["label"] != k["pool"] or c["t"] < start:
                continue
            if any(o[0].lower() == spk for o in c["outs"].values()):
                if hit is None or c["h"] < hit["h"]:
                    hit = {"how": "paid in the coinbase", "h": c["h"], "t": c["t"]}
        if hit is None:
            for x in rw.d["spends"]:
                if x["t"] < start or k["pool"] not in x.get("labels", {}):
                    continue
                if spk in x.get("hits", []):
                    if hit is None or x["h"] < hit["h"]:
                        hit = {"how": "paid later, from the pool's coinbase", "h": x["h"], "t": x["t"]}
        pool_blocks = sum(1 for c in rw.d["coinbases"].values()
                          if c["label"] == k["pool"] and c["t"] >= start and (end is None or c["t"] <= end))
        res[key] = {"path": k.get("path", "sv1"), "from": start, "to": end, "pool_blocks_since": pool_blocks,
                    "result": hit["how"] if hit else "waiting", "height": hit["h"] if hit else None,
                    "note": k.get("note", "")}
    return res


def choose_rows(sd, week, week_total, canaries):
    """One record per public pool: what its sv1 port and DATUM service cost, how the reward
    leaves its blocks, and what a hasher hands over on each path. Feeds both the
    "Choosing a pool" table and pools.json. Empty when pool-survey.json is absent."""
    try:
        sv = json.load(open(os.path.join(sd, "pool-survey.json")))
    except Exception:
        return [], None
    rows = []
    for r in sv.get("pools", []):
        if r.get("kind", "pool") != "pool":
            continue
        oc = r.get("onchain") or {}
        eps = r.get("endpoints", [])
        probed = [e for e in eps if e.get("probed_at")]
        if not probed and (oc.get("share_pct") or 0) < 1:
            continue
        terms = r.get("terms") or {}
        label = r["label"]
        n7 = week.get(label, 0) if week is not None and oc else None
        med, dom = oc.get("median_outputs"), oc.get("dominant_script_pct")
        pkey, paid, pdetail = payout_class(med, dom, "pool", own_from_survey(oc))
        custody = {"held": True, "finder": False, "coinbase": False, "elsewhere": False}.get(pkey)
        # A stratum port whose job was built on another chain is not a way to mine here,
        # one that answers a subscribe but hands a new worker no job is not either, and one
        # the pool's own site calls closed is not offered even while it answers.
        v1_all = [e for e in probed if e.get("verdict") == "stratum-v1"]
        v1 = [e["endpoint"] for e in v1_all if e.get("chain") == "this" and not e.get("closed")]
        v1_no_work = [e["endpoint"] for e in v1_all if e.get("chain") not in ("this", "other") and not e.get("closed")]
        v1_listed = any(e.get("expect") == "stratum-v1" and not e.get("closed") for e in eps)
        dstat = r.get("datum") or ""
        dshort = next((short for k, short in DATUM_SHORT if dstat.startswith(k)), "not found")
        datum_ok = dshort in DATUM_AVAILABLE
        dcheck = r.get("datum_check") or {}
        check = {k: dcheck.get(k) for k in ("result", "endpoint", "checked_at", "last_verified", "motd", "detail", "failed_runs", "why", "port_open")
                 if dcheck.get(k) is not None} if dcheck else None
        d_eps = [{"endpoint": e["endpoint"], **{k: e["datum_check"].get(k) for k in ("result", "checked_at", "last_verified", "reply_ms")}}
                 for e in probed if e.get("datum_check")]
        site = r.get("site") or {}
        # The path a pool offers, measured this hour: a stratum port on file (the pool's page
        # or docs, closed or not) that handed a job for this chain to the probe, with or
        # without the throwaway worker, is a public stratum path. A port that only answers
        # a subscribe (a marketplace door, a registered-rigs-only proxy) does not count.
        sv1_answering = [e["endpoint"] for e in v1_all]
        sv1_work = [e["endpoint"] for e in v1_all if e.get("chain") == "this"]
        # Tier credit for a DATUM service needs a published key and endpoint, or, with no
        # key to verify, a DATUM port that at least accepts a connection.
        datum_credit = dshort in ("yes, verified", "verified earlier, failing now", "published, handshake failing", "yes") \
            or (dshort == "endpoint published, no pubkey" and bool((check or {}).get("port_open")))
        if datum_credit and not sv1_work:
            tier, tier_label = 0, "DATUM only"
        elif datum_credit:
            tier, tier_label = 1, "DATUM, also takes stratum"
        elif sv1_answering or v1_listed:
            tier, tier_label = 2, "stratum only"
        else:
            tier, tier_label = 3, "no endpoint found"
        if v1:
            trust_v1 = "the block and your reward" if custody else ("the block" if custody is False else "the block, reward not measured")
        else:
            trust_v1 = None
        if datum_ok:
            trust_gw = "your reward" if custody else ("neither" if custody is False else "not measured")
        else:
            trust_gw = None
        rows.append({
            "pool": label, "link": r.get("link", ""),
            "blocks_7d": n7,
            "share_7d_pct": round(100 * n7 / week_total, 1) if n7 is not None and week_total else None,
            "blocks_per_day": round(n7 / 7, 1) if n7 is not None else None,
            "share_window_pct": oc.get("share_pct"), "class_mix": oc.get("class_mix"),
            "template_builder": oc.get("class_majority"),
            "payout": {"median_outputs": med, "dominant_script_pct": dom, "custody": custody, "class": pkey, "text": paid, "detail": pdetail},
            "sv1": {"endpoints": v1, "no_work": v1_no_work, "listed": v1_listed, "fee": terms.get("sv1_fee", ""),
                    "closed": r.get("sv1_closed"),
                    "other_chain": [e["endpoint"] for e in v1_all if e.get("chain") == "other"],
                    "closed_endpoints": [e["endpoint"] for e in v1_all if e.get("closed")],
                    "from_site": [e["endpoint"] for e in v1_all if e.get("discovered") and not e.get("third_party")],
                    "named_elsewhere": [e["endpoint"] for e in v1_all if e.get("third_party")]},
            "datum": {"status": dshort, "detail": dstat, "fee": terms.get("datum_fee", ""), "check": check, "endpoints": d_eps},
            "trust": {"sv1_port": trust_v1, "own_gateway": trust_gw},
            "datum_offered": datum_ok,
            "tier": tier, "tier_label": tier_label,
            "sv1_answering": sv1_answering, "sv1_work": sv1_work,
            "site": {"read": site.get("read"), "pages": len(site.get("pages") or []), "discovered": site.get("discovered") or [],
                     "named_elsewhere": site.get("named_elsewhere") or []},
            "changes": {"onchain": r.get("onchain_changes") or [], "gateway_names": r.get("gateway_names_today")},
            "claims": r.get("claims") or [],
            "canary": {path: canaries[(label, path)] for path in ("sv1", "datum") if (label, path) in canaries},
            "terms": terms,
            "consistency": r.get("consistency", "-"),
            "last_probed": max((e["probed_at"] for e in probed), default=None),
        })
    # Order: DATUM-only pools first, largest first (a bigger pool pays more often); then
    # pools with a DATUM service whose stratum ports also hand out work, SMALLEST first,
    # because the more of the network's blocks one of them already finds, the more its
    # stratum ports concentrate template building; stratum-only pools after that.
    rows.sort(key=lambda x: (x["tier"], not x["blocks_7d"],
                             (x["blocks_7d"] or 0) if x["tier"] == 1 else -(x["blocks_7d"] or 0),
                             (x["share_window_pct"] or 0) if x["tier"] == 1 else -(x["share_window_pct"] or 0)))
    for i, x in enumerate(rows, 1):
        x["rank"] = i
    return rows, sv.get("generated"), sv.get("changes") or []


def render_changes(rows, changes, E):
    """What pools changed lately: the pools' own dated statements, newest first, each
    followed by what the chain shows for that pool, and chain-only changes after."""
    onchain = {x["pool"]: x["changes"] for x in rows if x["changes"]["onchain"]}

    def chain_text(x):
        parts = []
        for c in x["onchain"]:
            if c["kind"] == "builder":
                how = {"D": "through DATUM gateways with the pool upstream", "G": "by a stand-alone gateway or the pool's own stratum server", "O": "by other software"}
                parts.append(f'since {E(c["since"])} its blocks are built {how.get(c["to"], c["to"])} (before: {how.get(c["from"], c["from"])})')
            elif c["kind"] == "payout":
                parts.append(f'since {E(c["since"])} its coinbases have a median of {c["to"]} outputs (before: {c["from"]})')
        if parts and x.get("gateway_names"):
            n = x["gateway_names"]
            parts[-1] += f', under {n} gateway name{"s" if n != 1 else ""} today'
        return "; ".join(parts)

    items = []
    for c in sorted(changes, key=lambda c: c.get("date", ""), reverse=True):
        line = f'<strong>{E(c.get("date", ""))} {E(c.get("pool", ""))}.</strong> {E(c.get("text", ""))}'
        if c.get("source"):
            line += f' <span class=note>({E(shown_source(c["source"]))})</span>'
        oc = onchain.pop(c.get("pool"), None)
        if oc:
            line += f' On chain: {chain_text(oc)}.'
        items.append(line)
    for pool, oc in sorted(onchain.items(), key=lambda kv: max(c["since"] for c in kv[1]["onchain"]), reverse=True):
        items.append(f'<strong>{E(pool)}.</strong> On chain: {chain_text(oc)}.')
    if not items:
        return ""
    return ('<h3 id="pool-changes">What changed lately</h3>\n<ul class="changes">\n'
            + "\n".join(f"<li>{it}</li>" for it in items) + "\n</ul>\n")


def render_choose(rows, generated, changes, E):
    """The hasher-facing table. Nothing is rendered without survey data."""
    if not rows:
        return ""

    def iso_t(v):
        try:
            return datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
        except Exception:
            return None

    def cell_v1(x):
        s = x["sv1"]
        closed = s.get("closed") or {}
        note = ""
        if closed:
            cl = next((c for c in x["claims"] if c["kind"] == "closure"), None)
            detail = (cl["claim"] + "; " + cl["found"] + ". " + shown_source(str(closed.get("source", "")))) if cl else \
                (str(closed.get("what", "")) + ", " + str(closed.get("date", "")) + ". " + shown_source(str(closed.get("source", ""))))
            if cl and cl["agree"] is False:
                note = "<br>" + tipped("site says closed, port still answers", detail, "warn")
            elif cl and cl["agree"]:
                note = "<br>" + tipped("site says closed, port refused", detail, "ok")
            else:
                note = "<br>" + tipped("site says closed", detail, "warn")
        if not s["endpoints"]:
            if s.get("no_work"):
                base = tipped("answers, hands out no work",
                              ", ".join(s["no_work"]) + " answered a subscribe, but no job for this chain reached the "
                              "probe, not even after it authorized a throwaway worker.", "note")
            elif s["listed"]:
                base = '<span class=note>listed, not reachable</span>'
            else:
                base = '<span class=note>none found</span>'
            return base + note
        out = "<br>".join(f'<span class=mono>{E(e)}</span>' for e in s["endpoints"][:2])
        if len(s["endpoints"]) > 2:
            out += f'<br><span class=note>and {len(s["endpoints"]) - 2} more</span>'
        return out + (f'<br>fee: {E(s["fee"])}' if s["fee"] else '<br><span class=note>fee not read</span>') + note

    def cell_datum(x):
        d = x["datum"]
        cls = DATUM_CLASS.get(d["status"], "")
        if d["detail"]:
            out = tipped(d["status"], d["detail"], cls)
        else:
            out = f'<span class="{cls}">{E(d["status"])}</span>' if cls else E(d["status"])
        c = d.get("check") or {}
        t = iso_t(c.get("checked_at") or "")
        if c.get("result") == "verified":
            out += "<br><span class=note>handshake " + (tt(t, "short") if t else "verified") + "</span>"
            if c.get("endpoint"):
                out += f'<br><span class=mono>{E(c["endpoint"])}</span>'
        elif c.get("result") == "failed":
            why = c.get("why") or c.get("detail") or "failed"
            out += "<br>" + tipped("handshake failed", why, "warn") + (f' <span class=note>{tt(t, "short")}</span>' if t else "")
            lv = iso_t(c.get("last_verified") or "")
            if lv:
                out += f'<br><span class=note>last verified {tt(lv, "short")}</span>'
        return out + (f'<br>fee: {E(d["fee"])}' if d["fee"] and d["status"] in DATUM_AVAILABLE else "")

    def cell_trust(t):
        if t is None:
            return '<span class=note>-</span>'
        if "not measured" in t:
            return f'<span class=note>{E(t)}</span>'
        n = ("block" in t) + ("reward" in t)
        cls = {2: "bad", 1: "warn", 0: "ok"}[n]
        return f'<span class="{cls}">{E(t)}</span>'

    def cell_canary(x):
        parts = []
        for path in ("sv1", "datum"):
            c = x["canary"].get(path)
            if not c:
                continue
            what = c["result"]
            if c["height"]:
                what += f" at {c['height']}"
            elif c["result"] == "waiting":
                what += f" after {c['pool_blocks_since']} of the pool's blocks"
            parts.append(f'{E("sv1 port" if path == "sv1" else "own gateway")}: {E(what)}')
        return "<br>".join(parts) if parts else '<span class=note>none yet</span>'

    def cell_claims(x):
        cs = x.get("claims") or []
        if not cs:
            return '<span class=note>no claim to test</span>'
        parts = []
        for c in cs:
            t = iso_t(c.get("checked_at") or "")
            detail = c["claim"] + ": " + c["found"] + "." + (" Checked " + tsz(t, "%Y-%m-%d %H:%M %Z") + "." if t else "") \
                + (" Source: " + shown_source(c["source"]) + "." if c.get("source") else "")
            head = {"closure": "closure", "datum": "DATUM service", "ports": "listed ports"}[c["kind"]]
            if c["agree"] is None:
                parts.append(tipped(head + ": not testable", detail, "note"))
            elif c["agree"]:
                parts.append(tipped(head + ": agrees", detail, "ok"))
            else:
                parts.append(tipped(head + ": differs", detail, "warn") + f'<br><span class=note>{E(c["found"])}</span>')
        return "<br>".join(parts)

    has_canary = any(x["canary"] for x in rows)
    canary_th = th("Canary", "choose_canary") if has_canary else ""

    # The question people actually ask: which pools take a DATUM gateway, and which do not.
    def name_pct(x):
        pct = x["share_7d_pct"]
        if pct is None:
            return E(x["pool"])
        return f'{E(x["pool"])} ({pct:.1f}%)' if pct < 1 else f'{E(x["pool"])} ({pct:.0f}%)'
    active = [x for x in rows if x["blocks_7d"]]
    tiers = {t: [x for x in rows if x["tier"] == t and (x["blocks_7d"] or t == 0)] for t in range(4)}
    parts = []
    if tiers[0]:
        parts.append("<strong>DATUM only, no stratum port on file handing out work:</strong> "
                     + ", ".join(name_pct(x) for x in tiers[0]) + ".")
    else:
        parts.append("<strong>No pool is DATUM-only this hour:</strong> every one with a DATUM service also has a stratum port handing out work.")
    if tiers[1]:
        parts.append("<strong>DATUM service, but stratum ports on file also hand out work:</strong> "
                     + ", ".join(name_pct(x) for x in tiers[1]) + ".")
    if tiers[2]:
        parts.append("<strong>Stratum only, no DATUM service found:</strong> " + ", ".join(name_pct(x) for x in tiers[2]) + ".")
    if tiers[3]:
        parts.append("<strong>No public endpoint found, on the site or the chain:</strong> " + ", ".join(name_pct(x) for x in tiers[3]) + ".")
    blind = sum((x["share_7d_pct"] or 0) for x in tiers[1] + tiers[2])
    if blind:
        parts.append(f"Pools with a stratum port handing out work found {blind:.0f}% of the last 7 days' blocks between them; how much of "
                     "that came through their stratum ports is not visible from the chain, since a pool's own gateway builds a block "
                     "the same way a miner's does.")
    differs = [(x, [c for c in x.get("claims") or [] if c["agree"] is False]) for x in rows]
    differs = [(x, cs) for x, cs in differs if cs]
    if differs:
        parts.append("<strong>Where a pool's own page and the probe differ:</strong> "
                     + "; ".join(E(x["pool"]) + ": " + ", ".join(E(c["claim"] + ", " + c["found"]) for c in cs) for x, cs in differs)
                     + ". Answering a subscribe and taking a worker is all the probe can see; whether shares there are still paid is not measured.")
    summary = " ".join(parts)
    changes_html = render_changes(rows, changes, E)
    site_read = max((x["site"]["read"] or "" for x in rows), default="")
    site_note = ""
    if site_read:
        t = iso_t(site_read)
        site_note = " Each pool's own pages were last read " + (tt(t, "minute") if t else E(site_read)) + \
                    "; a port a page shows that the list lacks is probed the next hour, and a DATUM service is verified with a real handshake."
    gen_t = iso_t(generated or "")
    gen_html = tt(gen_t, "minute") if gen_t else E(generated or "unknown")
    body = ""
    for x in rows:
        name = f'<a href="{E(x["link"])}" rel="noopener">{E(x["pool"])}</a>' if x["link"] else E(x["pool"])
        tag_cls = {0: "ok", 1: "warn", 2: "bad", 3: "note"}[x["tier"]]
        idle = [e for e in x["sv1_answering"] if e not in x["sv1_work"]]
        tag_tip = {0: "No stratum port on file handed out work for this chain this hour; the only way in is your own gateway."
                      + (" " + ", ".join(idle[:4]) + (" and more" if len(idle) > 4 else "")
                         + " answered a subscribe but gave the probe's throwaway worker no job." if idle else ""),
                   1: "Has a DATUM service, and stratum ports on file also handed out work: " + ", ".join(x["sv1_work"][:4])
                      + (" and more" if len(x["sv1_work"]) > 4 else "") + ". Every block found through those is built by the pool's node.",
                   2: "No DATUM service found; every block is built by the pool's node.",
                   3: "Nothing on the pool's site or docs to probe."}[x["tier"]]
        name += "<br>" + tipped(x["tier_label"], tag_tip, tag_cls)
        share = f'{x["share_7d_pct"]:.1f}%' if x["share_7d_pct"] is not None else "-"
        bpd = f'{x["blocks_per_day"]:.1f}' if x["blocks_per_day"] is not None else "-"
        body += (f'<tr><td>{name}</td><td class=n>{share}</td><td class=n>{bpd}</td>'
                 f'<td>{cell_datum(x)}</td><td>{cell_v1(x)}</td><td>{tipped(x["payout"]["text"], x["payout"]["detail"])}</td>'
                 f'<td>{cell_trust(x["trust"]["sv1_port"])}</td><td>{cell_trust(x["trust"]["own_gateway"])}</td>'
                 f'<td>{cell_claims(x)}</td>'
                 + (f'<td>{cell_canary(x)}</td>' if has_canary else "") + '</tr>')
    return f"""
<h2 id="pools">Choosing a pool</h2>
<p class="note">For anyone deciding where to point a miner. A pool can be reached in up to two ways: its public
stratum v1 port, where the pool's node builds the block, and a DATUM service, which your own DATUM gateway connects
to so that your node builds the block. The two <em>you hand the pool</em> columns say what each path gives up.
<em>The block</em> means the pool chooses the transactions. <em>Your reward</em> means the pool receives it and pays
you later from its balance, which is measured from its coinbases, not taken from its site. Fees are what each pool's
own site says. At the same hashrate you earn the same before fees on any pool; what changes is how often a payout
arrives, which follows blocks per day, and who holds the money in between.</p>
<p class="note">{summary}</p>
{changes_html}
<p class="note"><strong>Run your own gateway and point it at a pool that takes only DATUM.</strong> The block stays yours,
and where the pool pays in the coinbase, so does the reward. Every block found through a public stratum port is built by
the pool's node, so the pools that take the most stratum hashrate are the few nodes deciding what goes into most blocks;
pointing a miner at one of their stratum ports adds to that. The order here follows what the probe found this hour, not
the pool's size: <span class=ok>DATUM only</span> pools first, largest first because a larger pool pays more often; then
pools marked <span class=warn>DATUM, also takes stratum</span>, smallest first, because the more of the network a pool
already finds, the more its stratum ports concentrate template building; <span class=bad>stratum only</span> pools last.
A pool moves up the day its stratum ports stop handing out work. The same rows, with the tier, are published as
<a href="pools.json">pools.json</a> for other sites to use.</p>
<div class="wrap"><table class="stack wide dense">
<tr>{th("Pool", "pool")}{th("Share, 7 days", "choose_share", "n")}{th("Blocks per day", "choose_bpd", "n")}{th("DATUM service", "choose_datum")}{th("Public sv1 port", "choose_sv1")}{th("Reward leaves the block", "choose_paid")}{th("On the sv1 port you hand the pool", "choose_trust_v1")}{th("With your own gateway you hand the pool", "choose_trust_gw")}{th("Site vs probe", "choose_claims")}{canary_th}</tr>
{body}
</table></div>
<p class="note">Pools with a public endpoint or at least one percent of the survey window are listed;
individual miners, marketplaces and category labels are not. The pool's node builds every block found
through a stratum v1 port by construction, so that column needs no measurement. The reward column and
the on-chain share come from this site's own coinbase index.{site_note} Survey generated {gen_html}.</p>
"""


def node_tab_html(ranked, day_n):
    """The "Run your own node" tab: why, what it takes, and where to get the installer.
    ranked is the day's (pool, blocks) list, largest first."""
    E = html.escape
    if day_n and ranked:
        top_v = f"{E(ranked[0][0])}, {100 * ranked[0][1] / day_n:.0f}% of blocks"
        two = ranked[:2]
        two_v = f"{' and '.join(E(n) for n, _ in two)}, {100 * sum(c for _, c in two) / day_n:.0f}% of blocks"
    else:
        top_v = two_v = "no blocks yet"
    return f"""<h2>Run your own node</h2>
<p>Every block is built by some node. That node chooses which transactions go in the block and which are left out. When a few pools build the templates for most of the hashrate, a few nodes make that choice for everyone, and the miners doing the work have no say in it.</p>
<p>DATUM changes that. Your own node builds the block template, and your miners work on it. You can still mine with a pool for steady payouts: the pool counts your work and splits the reward, but it does not choose what goes in your blocks.</p>
<div class="cards">
<div class="card"><div class="k">Largest pool, last 24 h</div><div class="v">{top_v}</div></div>
<div class="card"><div class="k">Two largest pools, last 24 h</div><div class="v">{two_v}</div></div>
</div>
<p class="note">Running DATUM software is not the same as building your own template: a pool can run a DATUM gateway as its own front end and still build every template on its own node. What counts is whose node builds the block.</p>

<h2>Why it is worth the trouble</h2>
<ul class="how">
<li><strong>What goes in a block.</strong> A pool that builds every template for its miners is one place where transactions can be left out, by policy, under pressure, or by mistake. Thousands of miners each building their own blocks cannot all be leaned on at once.</li>
<li><strong>Who can rewrite recent history.</strong> A pool near half the hashrate can reorganize the chain on its own; the <a href="#share">Pool share</a> tab shows how close any pool is. Hashpower spread across many operators, each with its own node, takes that option away from everyone.</li>
<li><strong>Who checks the rules.</strong> A node that checks every block for itself takes no one's word for what is valid. The more of them there are, the harder it is to change the rules without everyone agreeing.</li>
</ul>

<h2>What you need to run a node</h2>
<ul class="how">
<li><strong>A computer that stays on.</strong> A spare PC or mini PC at home running Linux, or a rented server if you rent hashpower. No special hardware.</li>
<li><strong>A day to sync.</strong> A new node downloads and checks the whole chain before your miners can connect: a day or more and about 800 GB of internet data, but only about 40 GB of disk. If you already run a Bitcoin Knots node, the gateway can use that one instead.</li>
<li><strong>About an hour of your time</strong> to set it up. After that it runs by itself, starts again after a reboot, and updates with one command.</li>
<li><strong>Keeping it running.</strong> If your node is down, your miners stop; they do not fall back to someone else's template. The blocks are yours, and so is the job of keeping them coming.</li>
</ul>
<p>It is more work than typing a pool's address into your miner. The difference is who decides what your hashpower builds. If everyone who can run a node does, the chain does not depend on a few operators behaving well.</p>

<h2>Get started</h2>
<p><a href="{NODE_REPO}">knots-datum-node</a> sets up a DATUM gateway and, if you need one, a node on your own Linux computer. The node is <a href="{PLUMB_URL}">Plumb</a>, Bitcoin Knots plus reviewed spam-policy filters, unless you pick Knots as released. It asks a few plain questions, runs without root after a short administrator setup, shows everything it would do with <code>--dry-run</code> before it changes anything, and gives you a dashboard to see your miners. It is free and open source (MIT).</p>
<ul class="how">
<li><strong>You bought an ASIC and it is at home:</strong> run it on a computer at home, and point your miner at that computer over your home network.</li>
<li><strong>You rent hashpower:</strong> run it on a rented server the rental service can reach. Check that the provider allows it first; the README has notes on that.</li>
<li><strong>You already run a Bitcoin Knots node</strong>, such as an Umbrel, a Start9 or a Knots box: it can use that node and skip the download.</li>
</ul>
<p>New to running a node? <a href="/start/">Mine with your own node</a> explains it in plain terms. Then the <a href="{NODE_REPO}#readme">README on GitHub</a> walks through every step. Every commit is signed, the script checks the signature on the node release it downloads, and it builds the gateway from one fixed commit. Read it before you run it.</p>

<h2>Pool or solo</h2>
<p>With a DATUM pool you get a share of every block the pool finds, split by your share of recent work. Solo pays you the whole reward for any block you find, and nothing otherwise. The installer defaults to CONVOY because it is the DATUM pool running on this chain today. Any DATUM pool works, and this site does not endorse one; <a href="#choose">Choosing a pool</a> shows how each pool's blocks are built and paid.</p>
"""


def render_html(path, sd, st):
    E = html.escape
    now = NOW
    blocks = sorted((int(k), v) for k, v in st.get("blocks", {}).items() if v.get("time"))
    day = [b for h, b in blocks if now - b["time"] <= 86400]
    counts = {}
    unknown_addrs = set()
    for b in day:
        g = pool_group(b["pool"])
        counts[g] = counts.get(g, 0) + 1
        if g == "Unknown":
            unknown_addrs.add(b["pool"])
    total = len(day) or 1
    ranked = sorted(counts.items(), key=lambda kv: -kv[1])
    cols = [n for n, _ in ranked[:3]]
    earliest = min((b["time"] for _, b in blocks), default=now)

    hours = []
    h0 = hour_floor(now)
    for i in range(23, -1, -1):
        lo = h0 - i * 3600
        hb = [b for b in day if lo <= b["time"] < lo + 3600]
        row = {"label": tt(lo, "hour"), "n": len(hb), "na": lo + 3600 <= earliest}
        for c in cols:
            row[c] = sum(1 for b in hb if pool_group(b["pool"]) == c)
        hours.append(row)

    evs = []
    ev_path = os.path.join(sd, "events.jsonl")
    if os.path.exists(ev_path):
        with open(ev_path) as f:
            evs = [json.loads(l) for l in f if l.strip()]
    reorgs = [e for e in evs if e["type"] == "reorg"]
    def depth_counts(window):
        sel = [e for e in reorgs if now - e["_t"] < window]
        return ", ".join(f"depth {d}: {sum(1 for e in sel if e['depth'] == d)}" for d in sorted({e["depth"] for e in sel})) or "none"
    alerts = [e for e in evs if e.get("level") == "ALERT"]
    last_alert = tt(alerts[-1]["_t"]) if alerts else "none recorded"

    tip_h, tip_hash = st.get("tip_height"), st.get("tip_hash", "")
    ex = st.get("explorer_url") or ""
    ex_name = urllib.parse.urlparse(ex).hostname or "explorer"
    ex_link = f'<a href="{E(ex)}">{E(ex_name)}</a>' if ex else "explorer"
    tip_html = (f'<a href="{BLOCK_PAGES}/block/{int(tip_h)}/" target="_blank" rel="noopener"><code>{E(tip_hash)}</code></a>'
                if isinstance(tip_h, int) else f"<code>{E(tip_hash)}</code>")
    etip = st.get("explorer_tip")
    if etip is None:
        agree = ("unknown", "explorer not checked")
    elif st.get("explorer_mismatch_runs", 0) >= 2:
        agree = ("bad", f"disagrees at height {tip_h}")
    elif st.get("explorer_behind_runs", 0) >= 3:
        agree = ("bad", f"is {etip - tip_h} blocks ahead")
    elif st.get("explorer_fail_runs", 0) >= 10:
        agree = ("warn", "unreachable")
    else:
        agree = ("ok", f"agrees (tip {etip})")
    node_state = ("bad", f"unreachable for {st['rest_fail_runs']} runs") if st.get("rest_fail_runs", 0) >= 3 else ("ok", "reachable")

    cls_by_h = {}
    if os.path.exists(os.path.join(sd, "rewards.json")):
        cls_by_h = {c["h"]: c.get("cls", "O") for c in Rewards(sd).d["coinbases"].values()}
    day_h = {h: b for h, b in blocks if now - b["time"] <= 86400}
    node_html = node_tab_html(ranked, len(day))

    def builder_mix(group):
        cnt = {}
        for h, b in day_h.items():
            if pool_group(b["pool"]) == group and h in cls_by_h:
                cnt[cls_by_h[h]] = cnt.get(cls_by_h[h], 0) + 1
        n = sum(cnt.values())
        if not n:
            return "-"
        top = sorted(cnt.items(), key=lambda kv: -kv[1])
        return ", ".join(tipped(CLASS_NAMES[k] + (f" {100 * v / n:.0f}%" if len(top) > 1 else ""), CLASS_TIPS[k]) for k, v in top[:2])

    def rows_shares():
        out = []
        for n, k in ranked[:15]:
            label = f"Unknown ({len(unknown_addrs)} payout address{'es' if len(unknown_addrs) != 1 else ''})" if n == "Unknown" else n
            out.append(f'<tr id="{pool_slug(n)}" class="prow"><td>{E(label)}</td><td class=n>{k}</td><td class=n>{100 * k / total:.1f}%</td><td>{builder_mix(n)}</td></tr>')
        rest_n = sum(k for _, k in ranked[15:])
        if rest_n:
            out.append(f"<tr><td>{len(ranked) - 15} others</td><td class=n>{rest_n}</td><td class=n>{100 * rest_n / total:.1f}%</td><td></td></tr>")
        return "\n".join(out)

    def rows_hours():
        out = []
        for r in reversed(hours):
            label = r["label"] + (" so far" if r is hours[-1] else "")
            if r["na"]:
                out.append(f"<tr class=na><td>{label}</td><td class=n>-</td><td class=note colspan={len(cols)}>before the saved window</td></tr>")
                continue
            cells = []
            for c in cols:
                if not r["n"]:
                    cells.append("<td class=n>-</td>")
                    continue
                pct = 100 * r[c] / r["n"]
                cls = "n hi" if pct >= 50 else "n"
                cells.append(f"<td class=\"{cls}\">{pct:.0f}%</td>")
            out.append(f"<tr><td>{label}</td><td class=n>{r['n']}</td>{''.join(cells)}</tr>")
        return "\n".join(out)

    def block_link(h, hsh, kept=True):
        if kept and isinstance(h, int):
            return f'<a href="{BLOCK_PAGES}/block/{h}/" target="_blank" rel="noopener">{h}</a>'
        if isinstance(hsh, str) and re.fullmatch(r"[0-9a-f]{64}", hsh):
            return f'<span title="{hsh}">{E(str(h))}</span>'
        return E(str(h))

    def event_links(e):
        """Blocks named by an event, as links to the explorer: both sides of a reorg, the
        explorer's block on a mismatch."""
        if e["type"] == "reorg":
            kept = ", ".join(block_link(b.get("height", "?"), b.get("hash")) for b in e.get("new", []) if isinstance(b, dict))
            stale = ", ".join(block_link(b.get("height", "?"), b.get("hash"), kept=False) for b in e.get("old", []) if isinstance(b, dict))
            return f'<br><span class=note>kept {kept or "-"} &middot; stale {stale or "-"}</span>'
        if e["type"] == "explorer_mismatch" and e.get("explorer_hash"):
            return f'<br><span class=note>explorer block {block_link(e["height"], e["explorer_hash"], kept=False)}</span>'
        return ""

    def rows_events():
        out = []
        for e in evs[-25:][::-1]:
            line = line_for(e)
            lvl = e.get("level", "INFO")
            if line.startswith(lvl + " "):
                line = line[len(lvl) + 1:]
            out.append(f"<tr><td class=t>{tt(e['_t'], 'minute')}</td><td class={'alert' if lvl == 'ALERT' else 'info'}>{lvl}</td><td>{E(line)}{event_links(e)}</td></tr>")
        return "\n".join(out) or "<tr><td colspan=3 class=note>none yet</td></tr>"

    hour_heads = "".join(f"<th class=n>{E(c)}</th>" for c in cols)

    # One colour map, from the 24 h ranking, reused for every window so a pool keeps its colour
    # whichever range is selected (a filter must never repaint the survivors).
    colormap = pool_colormap(ranked)
    day_cls = {}
    for h, b in day_h.items():
        c = cls_by_h.get(h)
        if c:
            g = pool_group(b["pool"])
            day_cls.setdefault(g, {})[c] = day_cls.setdefault(g, {}).get(c, 0) + 1
    donut_notes = {g: CLASS_NAMES[max(cc, key=cc.get)] for g, cc in day_cls.items() if cc}

    RANGES = [1, 3, 6, 12, 24]
    DEFAULT_RANGE = 1
    panes = []
    for winh in RANGES:
        sel = [b for b in day if now - b["time"] <= winh * 3600]
        cnt = {}
        for b in sel:
            g = pool_group(b["pool"])
            cnt[g] = cnt.get(g, 0) + 1
        ranked_w = sorted(cnt.items(), key=lambda kv: -kv[1])
        slices = [(g, k, colormap[g], pool_slug(g)) for g, k in ranked_w if g in colormap]
        other = sum(k for g, k in ranked_w if g not in colormap)
        if other:
            slices.append(("Other", other, "var(--cat-other)", None))
        total = len(sel)
        if total:
            fig = donut_svg(slices, total, donut_notes)
            leg = donut_legend(slices, total)
            pane = f'<figure class="donutfig">{fig}</figure>{leg}'
        else:
            pane = '<p class="note">No blocks in this window.</p>'
        hid = "" if winh == DEFAULT_RANGE else " hidden"
        panes.append(f'<div class="donutpane" data-range="{winh}"{hid}>{pane}</div>')
    range_opts = "".join(f'<option value="{h}"{" selected" if h == DEFAULT_RANGE else ""}>{h} hour{"s" if h != 1 else ""}</option>' for h in RANGES)
    donut_panes = "".join(panes)
    strip_html = ""
    if os.path.exists(os.path.join(sd, "rewards.json")):
        latest_cb = sorted(Rewards(sd).d["coinbases"].values(), key=lambda c: -c["h"])[:16]
        strip_html = blocks_strip(latest_cb, colormap)
    win = len(st.get("chain", {}))
    wtimes = [b["time"] for b in st.get("blocks", {}).values() if b.get("time")]
    wspan = round((max(wtimes) - min(wtimes)) / 3600) if len(wtimes) > 1 else 0

    rw_path = os.path.join(sd, "rewards.json")
    reward_rows, move_rows, wallet_rows, block_rows, overlap_text, rw_note = "", "", "", "", "", ""
    if os.path.exists(rw_path):
        rw = Rewards(sd)
        tip_for = tip_h or 0
        summ = rw.summary(tip_for)
        def template_mix(cls):
            n = sum(cls.values()) or 1
            top = sorted(cls.items(), key=lambda kv: -kv[1])
            return ", ".join(tipped(CLASS_NAMES[k] + (f" {100 * v / n:.0f}%" if len(top) > 1 else ""), CLASS_TIPS[k]) for k, v in top[:2])

        kinds = survey_kinds(sd)
        owns = survey_own_addresses(sd)

        def payout_cell(label, p):
            if not p["recent"]:
                return "-"
            med, dom = recent_shape(p["recent"])
            kind = kinds.get(label) or ("individual" if label.startswith("Solo ") else None)
            return tipped(*payout_class(med, dom, kind, own_share(p["recent"], owns.get(label)))[1:])
        for label, p in summ[:12]:
            last = f"{tt(p['last_t'], 'minute')}<br>{E(p['last_kind'])}" if p["last_t"] else "never"
            mined = f"{p['mined'] / 1e8:.2f}"
            if p["paid_mined"]:
                mined = tipped(mined, f"{p['paid_mined'] / 1e8:.2f} BTC of this was paid straight to miners in the coinbase; "
                                      f"{p['own_mined'] / 1e8:.2f} BTC went to the pool's own address.")
            if p["own_mined"]:
                pct = f"{100 * p['own_moved'] / p['own_matured']:.0f}%" if p["own_matured"] else "-"
                own = (f"<td class=n>{p['own_matured'] / 1e8:.2f}</td><td class=n>{p['own_moved'] / 1e8:.2f}</td><td class=n>{pct}</td>"
                       f"<td class=n>{(p['own_mined'] - p['own_moved']) / 1e8:.2f}</td>")
            else:
                none = tipped("none", "This pool pays its miners in the coinbase and takes no output of its own, so none of the reward sits with the pool.")
                own = f"<td class=n>{none}</td><td class=n>-</td><td class=n>-</td><td class=n>{none}</td>"
            reward_rows += (f"<tr><td>{E(label)}</td><td class=n>{p['blocks']}</td><td>{template_mix(p['cls'])}</td><td>{payout_cell(label, p)}</td>"
                            f"<td class=n>{mined}</td>{own}<td class=t>{last}</td></tr>")
        latest = sorted(rw.d["coinbases"].values(), key=lambda c: -c["h"])[:20]
        for c in latest:
            reward_total = sum(v for _, v in c["outs"].values())
            fee = reward_total - subsidy(c["h"])
            tag = c.get("tags", ["", ""])
            tagtxt = " / ".join(t for t in tag if t)
            block_rows += (f"<tr><td class=n>{c['h']}</td><td class=t>{tt(c['t'], 'clock')}</td><td>{E(c['label'])}</td><td>{tipped(CLASS_NAMES[c.get('cls', 'O')], CLASS_TIPS[c.get('cls', 'O')])}</td>"
                           f"<td class=note>{E(tagtxt[:40])}</td><td class=note>{E(describe_header(c.get('hdr')))}</td><td class=n>{c.get('ntx', '-')}</td><td class=n>{len(c['outs'])}</td>"
                           f"<td class=n>{reward_total / 1e8:.4f}</td><td class=n>{max(fee, 0) / 1e8:.5f}</td></tr>")
        for x in sorted(rw.d["spends"], key=lambda x: -x["h"])[:12]:
            who = ", ".join(f"{E(k)} {v / 1e8:.3f}" for k, v in sorted(x["labels"].items(), key=lambda kv: -kv[1]))
            move_rows += (f"<tr><td class=t>{tt(x['t'], 'short')}</td><td class=n>{x['h']}</td><td>{who}</td><td class=n>{x['cb_sats'] / 1e8:.3f}</td>"
                          f"<td class=n>{x['n_cb']}</td><td class=n>{x['n_out']}</td><td>{tipped(x['kind'], KIND_TIPS.get(x['kind'], ''))}</td></tr>")
        # The same wallets and the same reward share the wallet_share alert uses.
        groups = rw.wallet_groups()
        since = {}
        for c in rw.d["coinbases"].values():
            since[c["label"]] = since.get(c["label"], 0) + 1
        take24, sats24, n24 = rw.wallet_shares(groups, now - 86400)
        take_f, sats_f, n_f = rw.wallet_shares(groups)
        wrows = []
        for g in groups:
            s24, p24 = take24.get(g, (0, 0))
            sf, pf = take_f.get(g, (0, 0))
            ls = sorted(g, key=lambda l: (-since.get(l, 0), l))  # by blocks, then name, so ties keep one order
            wrows.append((s24, sf, p24, pf, ls[0], ls))
        wrows.sort(key=lambda r: (-r[0], -r[1]))
        for s24, sf, p24, pf, primary, ls in wrows[:12]:
            others = ", ".join(E(l) for l in ls if l != primary)
            wallet_rows += (f"<tr><td>{E(primary)}</td><td class=note>{others or '-'}</td><td class=n>{100 * s24 / (sats24 or 1):.1f}%</td>"
                            f"<td class=n>{p24}</td><td class=n>{100 * sf / (sats_f or 1):.1f}%</td><td class=n>{pf}</td></tr>")
        multi = sum(1 for g in groups if len(g) > 1)
        overlap_text = (f"In the last 24 hours {n24} blocks paid {sats24 / 1e8:.2f} BTC in all. {len(groups)} wallets hold the own address "
                        f"of {sum(len(g) for g in groups)} labels; {multi} hold more than one.")
        rw_note = (f"{len(rw.d['coinbases'])} coinbases indexed since height {DEFAULT_FLOOR}, {len(rw.d['spends'])} transactions have spent one. "
                   "Moved means a coinbase output was spent: a payout to miners, a consolidation, or a transfer out. "
                   "The chain shows movement, not a sale. Held is mined minus moved and includes immature rewards.")
    forks_html = render_forks(sd, E, colormap, st)
    if os.path.exists(rw_path):
        week, week_total = week_counts(rw, now)
        canaries = canary_results(sd, rw)
    else:
        week, week_total, canaries = None, 0, {}
    choose, choose_gen, choose_changes = choose_rows(sd, week, week_total, canaries)
    choose_html = render_choose(choose, choose_gen, choose_changes, E)
    survey_html = render_survey(sd, E, {x["pool"]: x for x in choose})
    risk_html, risk_feed = render_risk(sd, st, rw if os.path.exists(rw_path) else None, E, now)
    knot = ('<svg class="mark" viewBox="0 0 773 773" width="60" height="60" role="img" aria-label="Bitcoin Knots">'
            '<circle cx="386.5" cy="386.5" r="380" fill="#f7931a"/>'
            '<circle cx="386.5" cy="386.5" r="380" fill="none" stroke="#b8651a" stroke-width="14"/>'
            '<g transform="translate(108 108) scale(0.72) translate(-144 -122)" fill="#2d4b25" stroke="#7cb342" stroke-width="9" stroke-linejoin="round">'
            + "".join(f'<path d="{d}"/>' for d in KNOTS_PATHS) + '</g></svg>')
    nav = '<nav class="tabs" aria-label="Sections"><ul>' + "".join(f'<li><a href="#{k}">{v}</a></li>' for k, v in TABS) + '</ul></nav>'
    tab_css = ", ".join(f'html[data-tab="{k}"] #{k}' for k, _ in TABS) + " { display: block; }"
    tab_ids = ", ".join(f"{k}: 1" for k, _ in TABS)
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="600">
<title>Bitcoin Knots reorg watch</title>
<meta name="description" content="Chain reorganizations, pool shares and block rewards on Bitcoin, measured from one Bitcoin Knots node. An independent monitor.">
<meta property="og:type" content="website">
<meta property="og:site_name" content="reorg.watch">
<meta property="og:title" content="Bitcoin Knots reorg watch">
<meta property="og:description" content="Chain reorganizations, pool shares and block rewards on Bitcoin, measured from one Bitcoin Knots node.">
<meta property="og:url" content="https://reorg.watch/">
<meta property="og:image" content="https://reorg.watch/og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="Bitcoin Knots reorg watch">
<meta name="twitter:description" content="Chain reorganizations, pool shares and block rewards on Bitcoin, measured from one Bitcoin Knots node.">
<meta name="twitter:image" content="https://reorg.watch/og.png">
<style>
html {{ font-size: 17.5px; }}
:root {{
  color-scheme: light dark;
  --ink: #171717; --paper: #f6f3ee; --card: #ffffff; --rule: #dcd5c8; --mute: #6b675f;
  --orange: #f7931a; --orange-tint: rgba(247, 147, 26, .26); --green: #2d4b25; --band: #2d4b25; --band-ink: #ffffff; --band-sub: #d9e3d3;
  --link: #2d4b25; --ok: #2e7d32; --warn: #a86400; --bad: #c62828;
  --cat-1: #2a78d6; --cat-2: #eb6834; --cat-3: #1baf7a; --cat-4: #eda100;
  --cat-5: #e87ba4; --cat-6: #008300; --cat-7: #4a3aa7; --cat-other: #b4ada0;
}}
@media (prefers-color-scheme: dark) {{ :root {{
  --ink: #f2f2f2; --paper: #171717; --card: #222222; --rule: #3a3a3a; --mute: #a09a90;
  --orange-tint: rgba(247, 147, 26, .22); --green: #9ccc65; --band: #1f3519; --band-ink: #f2f2f2; --band-sub: #b7c7ad;
  --link: #9ccc65; --ok: #8bc34a; --warn: #ffb74d; --bad: #ff6b60;
  --cat-1: #3987e5; --cat-2: #d95926; --cat-3: #199e70; --cat-4: #c98500;
  --cat-5: #d55181; --cat-6: #008300; --cat-7: #9085e9; --cat-other: #6b675f;
}} }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--paper); color: var(--ink); font: 16px/1.5 Manjari, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }}
a {{ color: var(--link); text-decoration: none; }} a:hover {{ text-decoration: underline; }}
header {{ background: var(--band); color: var(--band-ink); }}
header a {{ color: var(--band-ink); text-decoration: underline; text-decoration-color: var(--orange); }}
.bar {{ max-width: 88rem; margin: 0 auto; padding: 1.4rem 1.25rem 1.1rem; display: flex; align-items: center; gap: 1rem; }}
.mark {{ flex: none; filter: drop-shadow(0 1px 2px rgba(0,0,0,.35)); }}
h1 {{ margin: 0; font: 700 1.55rem/1.15 "Martel Sans", Georgia, "Times New Roman", serif; letter-spacing: -.01em; }}
.sub {{ margin: .2rem 0 0; color: var(--band-sub); font-size: .95rem; }}
main {{ max-width: 88rem; margin: 0 auto; padding: 0 1.25rem 3rem; }}
footer {{ max-width: 88rem; margin: 0 auto; padding: 0 1.25rem 2.5rem; color: var(--mute); font-size: .9rem; }}
.discord {{ display: flex; align-items: center; gap: .6rem; margin-top: .9rem; color: var(--ink); font-weight: 700; }}
.discord img {{ width: 28px; height: 28px; border-radius: 50%; flex: none; }}
h2 {{ font: 700 1.1rem/1.2 "Martel Sans", Georgia, "Times New Roman", serif; color: var(--green); margin: 2rem 0 .6rem; padding-bottom: .35rem; border-bottom: 2px solid var(--orange); }}
.note, .muted {{ color: var(--mute); }} .note {{ font-size: .95rem; margin: 0 0 .7rem; }}
.cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(13rem, 1fr)); gap: .75rem; margin-top: 1.2rem; }}
.card {{ background: var(--card); border: 1px solid var(--rule); border-radius: 6px; padding: .8rem .95rem; }}
.card .k {{ color: var(--green); font-size: .82rem; text-transform: uppercase; letter-spacing: .06em; }}
.card .v {{ font-size: 1.05rem; margin-top: .15rem; word-break: break-word; }}
.ok {{ color: var(--ok); }} .warn {{ color: var(--warn); }} .bad, .alert {{ color: var(--bad); font-weight: 700; }} .info {{ color: var(--mute); }}
.wrap {{ background: var(--card); border: 1px solid var(--rule); border-radius: 6px; }}
table {{ border-collapse: collapse; width: 100%; table-layout: fixed; }}
th, td {{ padding: .45rem .6rem; border-bottom: 1px solid var(--rule); text-align: left; vertical-align: top; overflow-wrap: break-word; }}
tr:last-child td {{ border-bottom: 0; }}
th {{ font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; color: var(--mute); background: var(--paper); }}
td.n, th.n {{ text-align: right; font-variant-numeric: tabular-nums; }}
td.n {{ white-space: nowrap; }}
table.wide {{ table-layout: auto; }}
table.dense {{ font-size: .88rem; }}
table.dense th {{ font-size: .7rem; letter-spacing: .03em; }}
table.dense th, table.dense td {{ padding: .35rem .45rem; }}
td.t {{ font-variant-numeric: tabular-nums; }}
td.hi {{ background: var(--orange-tint); font-weight: 700; }}
table.hours th:first-child, table.hours td:first-child {{ width: 22%; }}
table.hours th:nth-child(2), table.hours td:nth-child(2) {{ width: 14%; }}
tr.na td {{ color: var(--mute); font-size: .9rem; padding-top: .25rem; padding-bottom: .25rem; }}
code {{ font: .88em ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break: break-all; }}
[data-tip] {{ position: relative; }}
th [data-tip] {{ border-bottom: 1px dotted var(--mute); }}
td [data-tip] {{ border-bottom: 1px dotted var(--rule); }}
[data-tip]:hover::after, [data-tip]:focus::after {{ content: attr(data-tip); position: absolute; left: 0; top: calc(100% + .35rem); z-index: 9; width: 20rem; max-width: 80vw; white-space: normal; text-transform: none; letter-spacing: 0; font-weight: 400; font-size: .85rem; line-height: 1.45; color: var(--ink); background: var(--card); border: 1px solid var(--rule); border-radius: 6px; padding: .5rem .7rem; box-shadow: 0 6px 18px rgba(0, 0, 0, .22); }}
th.n [data-tip]:hover::after, th.n [data-tip]:focus::after, td.n [data-tip]:hover::after, td.n [data-tip]:focus::after {{ left: auto; right: 0; }}
.how li {{ margin: .3rem 0; }}
.tabs {{ position: sticky; top: 0; z-index: 5; background: var(--band); border-bottom: 5px solid var(--orange); box-shadow: 0 2px 6px rgba(0, 0, 0, .25); }}
.tabs ul {{ list-style: none; margin: 0 auto; padding: .5rem 1.25rem 0; max-width: 88rem; display: flex; gap: .4rem; align-items: flex-end; overflow-x: auto; scrollbar-width: none; }}
.tabs ul::-webkit-scrollbar {{ display: none; }}
.tabs a {{ display: block; padding: .6rem 1.2rem .55rem; white-space: nowrap; color: var(--band-ink); font: 700 1.05rem/1.2 "Martel Sans", Georgia, "Times New Roman", serif; background: rgba(255, 255, 255, .1); border: 1px solid rgba(255, 255, 255, .28); border-bottom: 0; border-radius: 9px 9px 0 0; }}
.tabs a:hover {{ background: rgba(255, 255, 255, .2); text-decoration: none; }}
.tabs a[aria-current] {{ background: var(--paper); color: var(--green); border-color: var(--orange); border-top-width: 4px; padding-top: calc(.6rem - 3px); }}
html.js section.tab {{ display: none; }}
{tab_css}
[id] {{ scroll-margin-top: 3.6rem; }}
.donutwrap {{ background: var(--card); border: 1px solid var(--rule); border-radius: 6px; padding: 1rem; }}
.donutpane {{ display: flex; flex-wrap: wrap; gap: 1rem 1.6rem; align-items: center; }}
.donutpane[hidden] {{ display: none; }}
.rangebar {{ display: flex; align-items: center; gap: .5rem; margin: 0 0 .6rem; font-size: .9rem; color: var(--mute); }}
.rangebar select {{ font: inherit; color: var(--ink); background: var(--card); border: 1px solid var(--rule); border-radius: 5px; padding: .2rem .4rem; }}
.donutfig {{ margin: 0; }}
.donut {{ width: 200px; height: 200px; display: block; }}
.donut-num {{ fill: var(--ink); font: 700 2rem/1 "Martel Sans", Georgia, serif; }}
.donut-sub {{ fill: var(--mute); font-size: .72rem; text-transform: uppercase; letter-spacing: .05em; }}
.legend {{ list-style: none; margin: 0; padding: 0; flex: 1 1 16rem; display: grid; grid-template-columns: 1fr 1fr; gap: .25rem 1.4rem; }}
.legend li {{ display: flex; align-items: center; gap: .45rem; font-size: .9rem; min-width: 0; }}
.legend .sw {{ width: .8rem; height: .8rem; border-radius: 2px; flex: none; }}
.legend .ln {{ overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.legend .lv {{ color: var(--mute); margin-left: auto; font-variant-numeric: tabular-nums; white-space: nowrap; }}
.legend a.lnk {{ color: inherit; text-decoration: none; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.legend a.lnk:hover {{ text-decoration: underline; }}
.donut a {{ cursor: pointer; }}
.prow {{ scroll-margin-top: 3.6rem; transition: background .3s; }}
.prow:target {{ background: var(--orange-tint); }}
.blocks {{ display: flex; flex-wrap: wrap; gap: .5rem; }}
.blk {{ width: 98px; border: 1px solid var(--rule); border-radius: 6px; background: var(--card); overflow: hidden; }}
.blk-top {{ height: 6px; }}
.blk-h {{ font: 700 1rem/1.2 ui-monospace, SFMono-Regular, Menlo, monospace; padding: .3rem .45rem 0; }}
.blk-pool {{ font-size: .78rem; padding: .1rem .45rem 0; color: var(--green); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
.blk-m {{ font-size: .75rem; padding: 0 .45rem; color: var(--mute); font-variant-numeric: tabular-nums; }}
.blk-age {{ font-size: .72rem; padding: .1rem .45rem .4rem; color: var(--mute); }}
@media (max-width: 520px) {{ .legend {{ grid-template-columns: 1fr; }} .blk {{ width: calc(50% - .25rem); }} }}
@media (max-width: 960px) {{
  table.wide, table.wide tbody, table.wide tr, table.wide td {{ display: block; width: 100%; }}
  table.wide tr.head {{ display: none; }}
  table.wide tr {{ border-bottom: 2px solid var(--rule); padding: .35rem 0; }}
  table.wide tr:last-child {{ border-bottom: 0; }}
  table.wide td {{ border: 0; padding: .12rem .6rem; text-align: left; white-space: normal; }}
  table.wide td.n {{ text-align: left; }}
  table.wide td::before {{ content: attr(data-l) ": "; color: var(--mute); }}
  table.wide td[colspan]::before, table.wide td:not([data-l])::before {{ content: ""; }}
}}
@media (max-width: 700px) {{
  table.stack, table.stack tbody, table.stack tr, table.stack td {{ display: block; width: 100%; }}
  table.stack tr.head {{ display: none; }}
  table.stack tr {{ border-bottom: 2px solid var(--rule); padding: .35rem 0; }}
  table.stack tr:last-child {{ border-bottom: 0; }}
  table.stack td {{ border: 0; padding: .12rem .6rem; text-align: left; white-space: normal; }}
  table.stack td.n {{ text-align: left; }}
  table.stack td::before {{ content: attr(data-l) ": "; color: var(--mute); }}
  table.stack td[colspan]::before, table.stack td:not([data-l])::before {{ content: ""; }}
  table.hours {{ font-size: .85rem; }}
  [data-tip]:hover::after, [data-tip]:focus::after {{ left: 0; right: auto; }}
  .tabs a {{ padding: .5rem .8rem .45rem; font-size: .95rem; }}
  .tabs a[aria-current] {{ padding-top: calc(.5rem - 3px); }}
}}
.forkscroll{{overflow-x:auto;padding:4px 0 2px}}
.forksvg{{height:auto;display:block}}
.forksvg .fh{{font:700 16px system-ui;fill:#fff}}
.forksvg .fp{{font:600 12px system-ui;fill:var(--ink)}}
.forksvg .fb{{font:700 11px system-ui;fill:#08120a}}
.forksvg .fg{{font:600 13px system-ui;fill:var(--mute)}}
.forksvg .fl{{font:700 12px system-ui;fill:var(--mute);text-transform:uppercase}}
.forksvg .fedge{{stroke:var(--rule);stroke-width:2;fill:none}}
.forksvg .fdash{{stroke-dasharray:6 5}}
.forksvg .fdead{{stroke-dasharray:4 3}}
.forksvg .fx{{stroke:var(--bad);stroke-width:2.5;stroke-linecap:round}}
.forksvg a{{cursor:pointer}}
.forksvg a:hover rect,.forksvg a:focus rect{{stroke:var(--orange);stroke-width:3}}
.forksvg a:hover .fp{{text-decoration:underline}}

.fkey{{display:inline-block;padding:1px 6px;margin-right:6px;border-radius:3px;font:600 10px system-ui;color:#08120a}}
</style>
</head>
<body>
<script nonce="NONCE">
(function () {{
  // Pick the tab before the body renders so the page never flashes every section. A hash
  // naming a section or a pool row inside a tab opens that tab; anything else opens the first.
  var tabs = {{{tab_ids}}}, inner = {{pools: "choose", risk: "reorgs"}};
  var h = (location.hash || "").slice(1);
  var t = tabs[h] ? h : (inner[h] || (h.indexOf("pool-") === 0 ? "share" : "{TABS[0][0]}"));
  document.documentElement.className += " js";
  document.documentElement.setAttribute("data-tab", t);
  window.addEventListener("hashchange", function () {{
    var k = (location.hash || "").slice(1);
    if (tabs[k]) document.documentElement.setAttribute("data-tab", k);
  }});
}})();
</script>
<header><div class="bar">{knot}<div><h1>Bitcoin Knots reorg watch</h1>
<p class="sub">Chain reorganizations and pool shares on Bitcoin, from one node running <a href="{PLUMB_URL}">Plumb</a>, Bitcoin Knots plus reviewed spam-policy filters. Generated {tt(now)}. Times are shown in your browser's time zone, <span class="tzname">{E(tsz(now, "%Z"))}</span> right now.</p></div></div></header>
{nav}
<main>
<div id="stale" hidden></div>

<section class="tab" id="reorgs">
<div class="cards">
<div class="card"><div class="k">{tipped("Node", TIPS["node"])}</div><div class="v {node_state[0]}">{E(node_state[1])}</div></div>
<div class="card"><div class="k">{tipped("Explorer", TIPS["explorer"])}</div><div class="v {agree[0]}">{ex_link if ex else ""} {E(agree[1])}</div></div>
<div class="card"><div class="k">{tipped("Reorgs, 24 h", TIPS["reorgs"])}</div><div class="v">{E(depth_counts(86400))}</div></div>
<div class="card"><div class="k">{tipped("Reorgs, 7 d", TIPS["reorgs"])}</div><div class="v">{E(depth_counts(7 * 86400))}</div></div>
<div class="card"><div class="k">{tipped("Last alert", TIPS["last_alert"])}</div><div class="v">{last_alert}</div></div>
<div class="card"><div class="k">{tipped("Tip", TIPS["tip"])}</div><div class="v">{tip_h}<br>{tip_html}</div></div>
</div>
{forks_html}
{risk_html}
<h2>Recent events</h2>
<p class="note">Depth-1 reorgs are ordinary ties between two blocks found seconds apart. Depth 2 and deeper, explorer disagreement, and a node that has fallen behind are alerts.</p>
<div class="wrap"><table class="stack">
<tr>{th("Time", "time", width="20%")}{th("Level", "level", width="10%")}{th("Event", "event")}</tr>
{rows_events()}
</table></div>
</section>

<section class="tab" id="share">
<h2>Pool share, <span id="rangelabel">last 1 hour</span></h2>
<p class="note">{tipped("Who is finding the blocks.", TIPS["pool_share"])} A pool near half the ring is the one that could reorganize the chain on its own. Click a slice or a legend entry to jump to that pool's row below.</p>
<div class="rangebar"><label for="rangesel">Window</label> <select id="rangesel">{range_opts}</select></div>
<div class="donutwrap">{donut_panes}</div>
<h2>Recent blocks</h2>
<p class="note">{tipped("The most recent blocks, newest first.", TIPS["recent_blocks"])} Colour marks the pool; grey is any pool outside the day's top seven.</p>
{strip_html}
<h2>Blocks by pool, last 24 hours</h2>
<p class="note">{len(day)} blocks. Pools are named from the coinbase payout address, then the coinbase tag, using <a href="{POOLS_REPO}">Kilombino's pool list</a>. Both are chosen by the miner, so treat names as claims. Shares are block counts and carry a few points of noise.</p>
<div class="wrap"><table class="stack">
<tr>{th("Pool", "pool", width="34%")}{th("Blocks", "blocks24", "n", "14%")}{th("Share", "share24", "n", "14%")}{th("Template built by", "builder")}</tr>
{rows_shares()}
</table></div>
<h2>By hour, <span class="tzname">{E(tsz(now, "%Z"))}</span></h2>
<p class="note">Most recent hour first. Share of that hour's blocks for the three largest pools of the day. Cells at or above half are marked.</p>
<div class="wrap"><table class="hours">
<tr>{th("Hour", "hour")}{th("Blocks", "blocks24", "n")}{hour_heads}</tr>
{rows_hours()}
</table></div>
<h2>Reward by wallet</h2>
<p class="note">One row per wallet: a label's own address and every address spent together with it, which means one key holder, though an exchange holding many people's coins is one too. Reward share is the part of all block reward paid to that wallet, in every block whoever found it. Blocks paid counts the blocks whose coinbase paid it anything, at any fraction: a count, not a share. {overlap_text}</p>
<div class="wrap"><table class="stack">
<tr>{th("Wallet", "wallet", width="18%")}{th("Other labels in this wallet", "wallet_labels")}{th("Reward share 24 h", "wallet_share24", "n", "11%")}{th("Blocks paid 24 h", "wallet_paid24", "n", "11%")}{th("Reward share since fork", "wallet_share_fork", "n", "11%")}{th("Blocks paid since fork", "wallet_paid_fork", "n", "11%")}</tr>
{wallet_rows or "<tr><td colspan=6 class=note>none</td></tr>"}
</table></div>
</section>

<section class="tab" id="rewards">
<h2>Reward flow since the fork</h2>
<p class="note">{rw_note or "Reward index disabled."}</p>
<div class="wrap"><table class="stack wide dense">
<tr>{th("Pool", "pool")}{th("Blocks", "blocks_fork", "n")}{th("Template built by", "builder")}{th("Coinbase payout", "payout")}{th("Mined BTC", "mined", "n")}{th("Matured", "matured", "n")}{th("Moved", "moved", "n")}{th("Moved / matured", "moved_pct", "n")}{th("Held", "held", "n")}{th("Last movement", "last_move")}</tr>
{reward_rows or "<tr><td colspan=10 class=note>none</td></tr>"}
</table></div>
<p class="note"><strong>Template built by</strong> comes from the coinbase layout the DATUM gateway writes. <em>DATUM pool</em>: a gateway with a DATUM pool upstream built the block and the pool only set the payout; that gateway is normally the miner's own, though a pool's public stratum port served by the pool's own gateway looks the same. <em>Gateway, stratum v1</em>: the gateway software running standalone, so the node of whoever owns the payout address built the block; for a pool label that is the pool. <em>Other</em>: software this page does not recognize. <strong>Coinbase payout</strong> is how the reward leaves the block, read from the coinbases: <em>paid to miners in the coinbase</em> (three or more outputs), <em>paid to the finder in the coinbase</em> (one or two outputs, to a different address each block), <em>paid in the coinbase to one address, not the pool's</em> (one or two outputs, most of the value to an address that is not one of the pool's known addresses, while the pool's own address takes only a small share), or <em>held by the pool, paid later</em> (one or two outputs, most of the value to one address; earlier versions of this page called this pool custody). Hover or tap a cell for the numbers behind it.</p>
<h2>Latest blocks</h2>
<div class="wrap"><table class="stack wide dense">
<tr>{th("Height", "height", "n")}{th("Time", "time")}{th("Pool", "pool")}{th("Template built by", "builder")}{th("Coinbase tags", "tags")}{th("Header", "hdr")}{th("Txs", "txs", "n")}{th("Outputs", "outputs", "n")}{th("Reward BTC", "reward", "n")}{th("Fees BTC", "fees", "n")}</tr>
{block_rows or "<tr><td colspan=9 class=note>none</td></tr>"}
</table></div>
<h2>Recent reward movements</h2>
<p class="note">Latest transactions spending coinbase outputs. Payout means three or more outputs, sweep means several rewards into one or two outputs, transfer means one reward to one or two outputs.</p>
<div class="wrap"><table class="stack">
<tr>{th("Time", "time", width="17%")}{th("Height", "height", "n", "9%")}{th("Pool (BTC)", "mv_pool")}{th("BTC", "mv_btc", "n", "10%")}{th("Rewards in", "mv_in", "n", "10%")}{th("Outputs", "mv_out", "n", "9%")}{th("Shape", "shape", width="11%")}</tr>
{move_rows or "<tr><td colspan=7 class=note>none yet</td></tr>"}
</table></div>
</section>

<section class="tab" id="choose">
{choose_html}
{survey_html}
</section>

<section class="tab" id="node">
{node_html}
</section>

<section class="tab" id="method">
<h2>How this page decides</h2>
<ul class="how">
<li><strong>Reorgs.</strong> {E(TIPS["reorgs"])}</li>
<li><strong>Explorer check.</strong> {E(TIPS["explorer"])}</li>
<li><strong>Pool names.</strong> {E(TIPS["pool"])}</li>
<li><strong>Template built by.</strong> {E(TIPS["builder"])}</li>
<li><strong>Coinbase payout.</strong> {E(TIPS["payout"])}</li>
<li><strong>Reversal risk.</strong> {E(TIPS["risk_table"])} {E(TIPS["risk_monitor"])}</li>
<li><strong>Choosing a pool.</strong> {E(TIPS["choose_trust_v1"])} {E(TIPS["choose_trust_gw"])} {E(TIPS["choose_datum"])} {E(TIPS["choose_sv1"])} {E(TIPS["choose_claims"])} {E(TIPS["choose_changes"])} {E(TIPS["choose_canary"])}</li>
<li><strong>Moved and held.</strong> {E(TIPS["moved"])} {E(TIPS["held"])}</li>
<li><strong>Wallets.</strong> {E(TIPS["wallet"])} {E(TIPS["wallet_share"])} {E(TIPS["wallet_alert"])}</li>
<li><strong>Movement shapes.</strong> {E(TIPS["shape"])}</li>
<li><strong>Header fields.</strong> {E(TIPS["hdr"])}</li>
<li><strong>Alerts.</strong> {E(TIPS["last_alert"])}</li>
</ul>
</section>

</main>
<footer>Produced by <a href="{REPO_URL}">reorg-watch</a>, an independent monitor. Not affiliated with the Bitcoin Knots project. The node runs <a href="{PLUMB_URL}">Plumb</a>; its filters change what it relays, not which blocks it accepts, so it follows the same chain as Knots. One node's view, cross-checked once a minute against {ex_link}. Block links open on <a href="{BLOCK_PAGES}">{BLOCK_PAGES_NAME}</a>, which grades every block since the fork for spam. Pool names from <a href="{POOLS_REPO}">Kilombino's pool list</a>. Reorgs are detected to a depth of {win} blocks, about {wspan} hours at the current rate. <a href="/privacy/">What this site logs</a>.
<a class="discord" href="https://discord.gg/QxhQMdxrJ7"><img src="/beh-discord.png" width="28" height="28" alt=""><span>Bitcoin Education Hub on Discord: discuss Bitcoin openly, without being banned for your ideas.</span></a></footer>
<script nonce="NONCE">
(function () {{
  // Tabs. Without JavaScript every section is on the page in order; with it, one at a time,
  // chosen by the URL hash so a link to any section or pool row still lands on it.
  var tabLinks = document.querySelectorAll('.tabs a');
  var tabOf = function (id) {{
    var el = id ? document.getElementById(id) : null;
    while (el && el !== document.body) {{
      if (el.tagName === 'SECTION' && (' ' + el.className + ' ').indexOf(' tab ') >= 0) return el.id;
      el = el.parentNode;
    }}
    return null;
  }};
  var showTab = function (id) {{
    document.documentElement.setAttribute('data-tab', id);
    for (var q = 0; q < tabLinks.length; q++) {{
      if (tabLinks[q].getAttribute('href') === '#' + id) tabLinks[q].setAttribute('aria-current', 'page');
      else tabLinks[q].removeAttribute('aria-current');
    }}
  }};
  var fromHash = function () {{
    var id = (location.hash || '').slice(1), t = tabOf(id) || '{TABS[0][0]}';
    showTab(t);
    if (id && id !== t) {{ var target = document.getElementById(id); if (target) target.scrollIntoView(); }}
  }};
  var nav = document.querySelector('.tabs');
  for (var w = 0; w < tabLinks.length; w++) tabLinks[w].addEventListener('click', function (ev) {{
    var id = this.getAttribute('href').slice(1);
    ev.preventDefault();
    showTab(id);
    try {{ history.replaceState(null, '', '#' + id); }} catch (e) {{ location.hash = id; }}
    if (nav && window.pageYOffset > nav.offsetTop) window.scrollTo(0, nav.offsetTop);
  }});
  window.addEventListener('hashchange', fromHash);
  fromHash();
}})();
</script>
<script nonce="NONCE">
(function () {{
  var gen = 1000 * parseInt(document.querySelector('.sub time[data-epoch]').getAttribute('data-epoch'), 10);
  var box = document.getElementById('stale');
  // Empty and hidden in the HTML, so link previews and readers without JavaScript see only the
  // generation time above; shown here only when the page really is old.
  var show = function (msg) {{ box.textContent = msg; box.hidden = false; }};
  var hide = function () {{ box.hidden = true; }};
  // Fallback only when the origin is unreachable: judge by the device clock, which may be wrong.
  var deviceCheck = function () {{
    var mins = Math.round((Date.now() - gen) / 60000);
    if (!isNaN(mins) && mins > 20) show('This copy is about ' + mins + ' minutes old by your device clock. If the clock is right, the page stopped updating.');
    else hide();
  }};
  // Authoritative check: ask the origin its time and how old the current page is. Device clock not used.
  var serverCheck = function () {{
    if (typeof fetch !== 'function') {{ deviceCheck(); return; }}
    var req;
    try {{ req = fetch(location.pathname + '?_=' + Date.now(), {{ cache: 'no-store' }}); }}
    catch (e) {{ deviceCheck(); return; }}
    req.then(function (r) {{
      var serverNow = Date.parse(r.headers.get('date'));
      return r.text().then(function (html) {{
        var m = html.match(/class="sub"[\\s\\S]*?data-epoch="(\\d+)"/);
        var live = m ? 1000 * parseInt(m[1], 10) : NaN;
        if (!isNaN(serverNow) && !isNaN(live) && serverNow - live > 15 * 60000)
          show('The page has not regenerated for ' + Math.round((serverNow - live) / 60000) + ' minutes. The page generator has stopped; treat everything below as stale.');
        else if (!isNaN(live) && live - gen > 5 * 60000)
          show('You are viewing a cached copy from ' + Math.round((live - gen) / 60000) + ' minutes ago. Reload for the current page.');
        else hide();
      }});
    }}).catch(deviceCheck);
  }};
  serverCheck();
  setInterval(serverCheck, 300000);
  // Re-render every timestamp in the viewer's own time zone; the server text stays as the fallback.
  var pad = function (n) {{ return (n < 10 ? '0' : '') + n; }};
  var zone = '';
  try {{
    var parts = new Intl.DateTimeFormat(undefined, {{ timeZoneName: 'short' }}).formatToParts(new Date());
    for (var i = 0; i < parts.length; i++) if (parts[i].type === 'timeZoneName') zone = parts[i].value;
  }} catch (e) {{}}
  var els = document.querySelectorAll('time[data-epoch]');
  for (var j = 0; j < els.length; j++) {{
    var el = els[j], d = new Date(1000 * parseInt(el.getAttribute('data-epoch'), 10));
    if (isNaN(d.getTime())) continue;
    var Y = d.getFullYear(), M = pad(d.getMonth() + 1), D = pad(d.getDate()), h = pad(d.getHours()), m = pad(d.getMinutes()), s = pad(d.getSeconds());
    var f = el.getAttribute('data-fmt'), out;
    if (f === 'full') out = Y + '-' + M + '-' + D + ' ' + h + ':' + m + ':' + s + (zone ? ' ' + zone : '');
    else if (f === 'minute') out = Y + '-' + M + '-' + D + ' ' + h + ':' + m;
    else if (f === 'clock') out = h + ':' + m + ':' + s;
    else if (f === 'short') out = M + '-' + D + ' ' + h + ':' + m;
    else if (f === 'hour') out = h + ':' + m;
    else if (f === 'ago') {{ var a = Math.max(0, Math.floor(Date.now() / 1000) - parseInt(el.getAttribute('data-epoch'), 10)); out = a < 60 ? a + 's' : (a < 3600 ? Math.floor(a / 60) + 'm' : (a < 86400 ? Math.floor(a / 3600) + 'h' : Math.floor(a / 86400) + 'd')); }}
    if (out) el.textContent = out;
  }}
  if (zone) {{ var zs = document.querySelectorAll('.tzname'); for (var k = 0; k < zs.length; k++) zs[k].textContent = zone; }}
  var rsel = document.getElementById('rangesel');
  if (rsel) {{
    try {{ var saved = localStorage.getItem('reorgwatch-range'); if (saved) rsel.value = saved; }} catch (e) {{}}
    var applyRange = function () {{
      var v = rsel.value, panes = document.querySelectorAll('.donutpane');
      for (var i = 0; i < panes.length; i++) panes[i].hidden = panes[i].getAttribute('data-range') !== v;
      var lbl = document.getElementById('rangelabel');
      if (lbl) lbl.textContent = 'last ' + v + (v === '1' ? ' hour' : ' hours');
      try {{ localStorage.setItem('reorgwatch-range', v); }} catch (e) {{}}
    }};
    rsel.addEventListener('change', applyRange);
    applyRange();
  }}
}})();
</script>
<script nonce="NONCE">
(function () {{
  // Reload when a block is found, not on a timer: poll tip.json, which is written straight
  // after the page, so a change there means new content is already there.
  var here = {tip_h};
  var done = false;
  function refresh(h) {{
    if (done || !h || h <= here) return;   // only forward
    done = true;
    // Confirm the new height in tip.json (the page is written before it), or give up and
    // reload anyway, rather than reloading onto the old page and bouncing again.
    // The reload goes to ?b=<height> so a CDN in front can serve one cached copy of the
    // new page to every viewer. A bare reload would fetch the cached OLD page, whose
    // script would hear the same block and reload again until that entry expired. The
    // give-up path uses a key nobody else shares, so a still-stale page is never cached
    // under the new height. replace() keeps these out of the history.
    var tries = 0;
    var go = function (key) {{ location.replace(location.pathname + "?b=" + key + location.hash); }};
    (function confirm() {{
      fetch("tip.json?t=" + Date.now(), {{cache: "no-store"}})
        .then(function (r) {{ return r.ok ? r.json() : null; }})
        .then(function (d) {{
          if (d && d.height >= h) go(h);
          else if (++tries > 8) go(h + "-" + Date.now());
          else setTimeout(confirm, 1200);
        }})
        .catch(function () {{ if (++tries > 8) go(h + "-" + Date.now()); else setTimeout(confirm, 1200); }});
    }})();
  }}
  // --- poll the sidecar ---
  var fails = 0, polling = false;
  function schedule() {{ setTimeout(poll, fails > 3 ? 60000 : 3000); }}
  function poll() {{
    if (done) return;
    fetch("tip.json?t=" + Date.now(), {{cache: "no-store"}})
      .then(function (r) {{ return r.ok ? r.json() : null; }})
      .then(function (d) {{ fails = 0; if (d) refresh(d.height); schedule(); }})
      .catch(function () {{ fails++; schedule(); }});
  }}
  function startPolling() {{ if (!polling) {{ polling = true; schedule(); }} }}
  startPolling();
}})();
</script>
</body>
</html>
"""
    page = stackable(page)
    # errors="replace": a lone surrogate in a pool name would otherwise stop every render
    # while its block is on the page
    with open(path + ".tmp", "w", errors="replace") as f:
        f.write(page)
    os.replace(path + ".tmp", path)
    if choose:
        # The same rows as the "Choosing a pool" table, for other sites. Addresses of
        # canaries are never included; only what happened to them.
        feed = {"generated": int(now), "tip_height": tip_h, "survey_generated": choose_gen,
                "window_days": 7, "source": REPO_URL,
                "method": {"share_7d_pct": TIPS["choose_share"], "payout": TIPS["choose_paid"],
                           "sv1": TIPS["choose_sv1"], "datum": TIPS["choose_datum"],
                           "trust_sv1_port": TIPS["choose_trust_v1"], "trust_own_gateway": TIPS["choose_trust_gw"],
                           "changes": TIPS["choose_changes"], "claims": TIPS["choose_claims"], "canary": TIPS["choose_canary"],
                           "tier": "0 = DATUM only (a DATUM service, and no stratum port on file handed out work for this chain this hour); 1 = a DATUM service plus stratum ports that hand out work; 2 = stratum only; 3 = no endpoint found. A port that answers a subscribe but gives a throwaway worker no job does not count. Rows are ordered by tier, tier 1 smallest first.",
                           "terms": "What each pool's own site says, with the URL and the date it was read. Not verified."},
                "changes": choose_changes,
                "pools": choose}
        fp = os.path.join(os.path.dirname(path) or ".", "pools.json")
        with open(fp + ".tmp", "w") as f:
            json.dump(feed, f, indent=1, sort_keys=True)
        os.replace(fp + ".tmp", fp)
    if risk_feed:
        risk_feed.update({"generated": int(now), "tip_height": tip_h, "source": REPO_URL,
                          "method": {"table": TIPS["risk_table"], "confirmations": TIPS["risk_confs"], "monitoring": TIPS["risk_monitor"]}})
        fp = os.path.join(os.path.dirname(path) or ".", "risk.json")
        with open(fp + ".tmp", "w") as f:
            json.dump(risk_feed, f, indent=1, sort_keys=True)
        os.replace(fp + ".tmp", fp)


def load_state(path):
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return {}


def save_state(path, st):
    with open(path + ".tmp", "w") as f:
        json.dump(st, f, indent=1, sort_keys=True)
    os.replace(path + ".tmp", path)


def seed(rest, st, H, keep, floor, pools):
    start = max(floor, H - keep + 1)
    hdrs = rest.headers(rest.hash_at(start), H - start + 1)
    st["chain"] = {str(h["height"]): h["hash"] for h in hdrs}
    st["blocks"] = {}
    for h in hdrs:
        remember(st, describe_block(rest, pools, h["height"], h["hash"]))
    st["tip_height"] = max(int(k) for k in st["chain"])
    st["tip_hash"] = st["chain"][str(st["tip_height"])]
    st["seeded_at"] = ts()


def backfill(rest, st, pools, chain, limit=500):
    """Attribute heights in the window that have no block record yet (upgrades, gaps)."""
    have = st.setdefault("blocks", {})
    for h in sorted(k for k in chain if str(k) not in have)[:limit]:
        remember(st, describe_block(rest, pools, h, chain[h]))


def report(sd, st):
    chain = st.get("chain", {})
    if not chain:
        print("no state yet; run with --init")
        return
    hs = sorted(int(k) for k in chain)
    print(f"tip {st.get('tip_height')} {st.get('tip_hash')}  updated {st.get('updated')}")
    print(f"window {hs[0]}-{hs[-1]} ({len(hs)} heights, {len(st.get('blocks', {}))} attributed)  seeded {st.get('seeded_at')}")
    print(f"explorer tip {st.get('explorer_tip')}  mismatch_runs {st.get('explorer_mismatch_runs', 0)}  "
          f"behind_runs {st.get('explorer_behind_runs', 0)}  fail_runs {st.get('explorer_fail_runs', 0)}  "
          f"rest_fail_runs {st.get('rest_fail_runs', 0)}")
    rw_path = os.path.join(sd, "rewards.json")
    if os.path.exists(rw_path):
        rw = Rewards(sd)
        print(f"rewards: {len(rw.d['coinbases'])} coinbases indexed to {rw.d['scanned_to']}, {len(rw.d['spends'])} spending txs, "
              f"named-label overlaps {len(rw.overlaps())}")
        for label, p in rw.summary(st.get("tip_height", 0))[:8]:
            print(f"  {label[:22]:22s} blocks {p['blocks']:5d}  mined {p['mined'] / 1e8:9.3f}  moved {p['moved'] / 1e8:9.3f}  "
                  f"held {(p['own_mined'] - p['own_moved']) / 1e8:9.3f}  last {ts(p['last_t']) if p['last_t'] else '-'}")
    ev_path = os.path.join(sd, "events.jsonl")
    if not os.path.exists(ev_path):
        print("no events")
        return
    with open(ev_path) as f:
        evs = [json.loads(l) for l in f if l.strip()]
    day = [e for e in evs if NOW - e["_t"] < 86400 and e["type"] == "reorg"]
    week = [e for e in evs if NOW - e["_t"] < 7 * 86400 and e["type"] == "reorg"]
    depths = lambda L: ",".join(f"d{d}:{sum(1 for e in L if e['depth'] == d)}" for d in sorted({e["depth"] for e in L})) or "none"
    print(f"reorgs 24h: {depths(day)}   7d: {depths(week)}   total events: {len(evs)}")
    for e in evs[-10:]:
        print(f"  {ts(e['_t'])} {line_for(e)}")


def main():
    # Outside text reaches some log lines; one that will not encode must not end the run.
    sys.stdout.reconfigure(errors="backslashreplace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--init", action="store_true")
    ap.add_argument("--report", action="store_true")
    ap.add_argument("--state", default=os.path.expanduser("~/.reorg-watch"))
    ap.add_argument("--rest", default="http://127.0.0.1:8332/rest")
    ap.add_argument("--explorer", default="https://mempool.guide")
    ap.add_argument("--notify", default="")
    ap.add_argument("--alert-depth", type=int, default=2)
    ap.add_argument("--keep", type=int, default=400)
    ap.add_argument("--floor", type=int, default=DEFAULT_FLOOR)
    ap.add_argument("--html", default="")
    ap.add_argument("--no-rewards", action="store_true")
    ap.add_argument("--reattribute", action="store_true", help="re-run pool attribution for every block in the window")
    ap.add_argument("--tz", default="UTC", help="time zone for the status page, e.g. America/New_York")
    ap.add_argument("--sweep-btc", type=float, default=10.0)
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--maturity", help="regtest: START:ENFORCE:RELEASE[:EXPIRY], the values given to "
                    "-testcoinbasematuritylong[expiry]; replaces the mainnet coinbase maturity schedule")
    args = ap.parse_args()
    global PAGE_TZ, MATURITY
    if args.maturity:
        MATURITY = Maturity.regtest(args.maturity)
    try:
        PAGE_TZ = ZoneInfo(args.tz)
    except Exception:  # noqa: BLE001
        print(f"{ts()} unknown time zone {args.tz!r}, using UTC")

    sd = args.state
    os.makedirs(sd, exist_ok=True)
    state_path = os.path.join(sd, "state.json")
    st = load_state(state_path)
    if args.report:
        report(sd, st)
        return 0

    lock = open(os.path.join(sd, "lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        if args.verbose:
            print(f"{ts()} previous run still active, skipping")
        return 0

    rest = Rest(args.rest)
    events = []
    try:
        info = rest.chaininfo()
    except Exception as e:  # noqa: BLE001
        st["rest_fail_runs"] = st.get("rest_fail_runs", 0) + 1
        if st["rest_fail_runs"] == 3 or (st["rest_fail_runs"] > 3 and st["rest_fail_runs"] % 30 == 0):
            events.append({"type": "node_unreachable", "level": "ALERT", "runs": st["rest_fail_runs"], "error": str(e)})
        finish(sd, args, st, state_path, events)
        return 0
    if st.get("rest_fail_runs"):
        events.append({"type": "node_reachable_again", "level": "INFO", "after_runs": st["rest_fail_runs"]})
    st["rest_fail_runs"] = 0

    H, X = info["blocks"], info["bestblockhash"]
    if info.get("initialblockdownload") or info["headers"] > H + 6:
        st["syncing_runs"] = st.get("syncing_runs", 0) + 1
        if st["syncing_runs"] == 1:
            events.append({"type": "node_syncing", "level": "INFO", "blocks": H, "headers": info["headers"]})
        finish(sd, args, st, state_path, events)
        return 0
    st["syncing_runs"] = 0

    pools = Pools(os.path.join(sd, "pools-v2.json"), args.verbose)
    if args.init or not st.get("chain"):
        seed(rest, st, H, args.keep, args.floor, pools)
        if not args.no_rewards:
            rw = Rewards(sd)
            chain0 = {int(k): v for k, v in st["chain"].items()}
            rw.sync(rest, pools, chain0, st["blocks"], st["tip_height"], None, args.floor, 0, args.verbose)
        finish(sd, args, st, state_path, events)
        print(f"{ts()} seeded window {min(int(k) for k in st['chain'])}-{st['tip_height']} tip {short(st['tip_hash'])}")
        return 0

    if args.reattribute:
        changed = 0
        for k, hsh in st["chain"].items():
            was = st["blocks"].get(k, {}).get("pool")
            remember(st, describe_block(rest, pools, int(k), hsh))
            changed += st["blocks"][k]["pool"] != was
        print(f"{ts()} re-attributed {len(st['chain'])} blocks, {changed} renamed")

    chain = {int(k): v for k, v in st["chain"].items()}
    last_tip = st["tip_height"]
    floor = min(chain)

    # Common ancestor: cheap path first (old tip still on the active chain).
    ancestor = None
    h = min(H, last_tip)
    while h >= floor:
        if chain.get(h) == rest.hash_at(h):
            ancestor = h
            break
        h -= 1

    if ancestor is None:
        events.append({"type": "reorg_beyond_window", "level": "ALERT", "window": args.keep, "window_floor": floor,
                       "old_tip": {"height": last_tip, "hash": st["tip_hash"]}, "new_tip": {"height": H, "hash": X}})
        seed(rest, st, H, args.keep, args.floor, pools)
        finish(sd, args, st, state_path, events)
        return 0

    depth = last_tip - ancestor
    if depth > 0:
        old = [describe_block(rest, pools, hh, chain[hh]) for hh in range(ancestor + 1, last_tip + 1)]
        new = [describe_block(rest, pools, hh, rest.hash_at(hh)) for hh in range(ancestor + 1, min(H, last_tip) + 1)]
        events.append({"type": "reorg", "level": "ALERT" if depth >= args.alert_depth else "INFO", "depth": depth,
                       "ancestor": {"height": ancestor, "hash": chain[ancestor]}, "old": old, "new": new,
                       "new_tip": {"height": H, "hash": X}})

    blocks = st.setdefault("blocks", {})
    for hh in [k for k in chain if k > ancestor]:
        del chain[hh]
        blocks.pop(str(hh), None)
    n = H - ancestor
    if 0 < n <= 3:
        for hh in range(ancestor + 1, H + 1):
            chain[hh] = rest.hash_at(hh)
    elif n > 3:
        for hdr in rest.headers(rest.hash_at(ancestor + 1), n):
            chain[hdr["height"]] = hdr["hash"]
    top = max(chain)
    for hh in [k for k in chain if k < top - args.keep + 1]:
        del chain[hh]
        blocks.pop(str(hh), None)
    for hh in range(ancestor + 1, top + 1):
        remember(st, describe_block(rest, pools, hh, chain[hh]))
    backfill(rest, st, pools, chain)
    st["chain"] = {str(k): v for k, v in chain.items()}
    st["tip_height"], st["tip_hash"] = top, chain[top]

    if args.explorer:
        explorer_check(args.explorer, st, top, chain[top], events, args.verbose)

    rw = None
    if not args.no_rewards:
        try:
            rw = Rewards(sd)
            events += rw.sync(rest, pools, chain, st["blocks"], top, ancestor if depth > 0 else None, args.floor,
                              int(args.sweep_btc * 1e8), args.verbose)
        except Exception as e:  # noqa: BLE001
            print(f"{ts()} reward index failed: {e}")

    concentration_checks(sd, st, events, NOW, rw)
    competing_branch_checks(sd, st, events, NOW, rest, rw, pools)
    try:
        refused_branch_checks(sd, st, events, NOW, args.explorer)
    except Exception as e:  # noqa: BLE001 - a bad state file must not stop the page or the mail
        print(f"{ts()} refused branch check failed: {e}")

    finish(sd, args, st, state_path, events)
    if args.verbose and not events:
        print(f"{ts()} ok tip {top} {short(chain[top])} window {min(chain)}-{top}")
    return 0


def finish(sd, args, st, state_path, events):
    st["updated"] = ts()
    save_state(state_path, st)
    if args.html and st.get("chain"):
        try:
            render_html(args.html, sd, st)
        except Exception as e:  # noqa: BLE001
            print(f"{ts()} html render failed: {e}")
        else:
            # A few bytes for the open page to poll, so it reloads when a block lands
            # instead of on a blind timer. Written last, so it never advertises a tip the
            # page does not yet show.
            try:
                tmp = args.html + ".tip.tmp"
                with open(tmp, "w") as f:
                    json.dump({"height": st.get("tip_height"), "hash": st.get("tip_hash"),
                               "generated": int(NOW)}, f)
                os.replace(tmp, os.path.join(os.path.dirname(args.html) or ".", "tip.json"))
            except OSError as e:
                print(f"{ts()} tip.json write failed: {e}")
    if not events:
        return
    md_path = os.path.join(sd, "reorg-log.md")
    if not os.path.exists(md_path):
        with open(md_path, "w") as f:
            f.write("# Reorg log\n\nChain reorganizations and explorer disagreements seen by a Bitcoin Knots node "
                    "on the BLAKE2b chain. Depth-1 events are ordinary ties. Pools are identified by coinbase "
                    "tag plus payout address, then payout address, then tag.\n\n")
    alerts = []
    with open(os.path.join(sd, "events.jsonl"), "a") as ev, open(md_path, "a", errors="replace") as md:
        for e in events:
            e["_t"] = NOW
            ev.write(json.dumps(e, sort_keys=True) + "\n")
            md.write(md_for(e))
            line = plain_line(line_for(e))
            print(f"{ts()} {line}")
            if e.get("level") == "ALERT":
                alerts.append(line)
    if alerts and args.notify:
        msg = "reorg-watch " + ts() + "\n" + "\n".join(alerts) + "\n"
        try:
            subprocess.run(args.notify, shell=True, input=msg.encode(), env=dict(os.environ, REORG_MSG=msg), timeout=60)
        except Exception as e:  # noqa: BLE001
            print(f"{ts()} notify failed: {e}")


if __name__ == "__main__":
    sys.exit(main())
