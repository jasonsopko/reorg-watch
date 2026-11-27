# reorg-watch

Watches a Bitcoin Knots node for chain reorganizations, names the pools on
both sides, and mails you when one is deep enough to matter. It also follows
the rewards: which pool has moved how much of what it mined, and whether one
wallet is collecting under more than one pool name.

Everything comes from the node's REST interface. No electrs, no address
index, no RPC credentials.

A node's built-in fork warning fires only when it sees an invalid chain with
six blocks more work than its own. A reorg made of valid blocks, which is
what a majority miner produces, triggers nothing, and Knots has no
reorg-depth option. With half the BLAKE2b hashrate behind one pool, a
minute-by-minute record of what the chain actually did is the cheapest thing
anyone can run.

## What it checks

Once a minute, from the node's REST interface:

| Event | Level | Meaning |
|---|---|---|
| reorg, depth 1 | INFO | Two blocks at one height and the node switched. Ordinary at short block intervals. |
| reorg, depth 2 or more | ALERT | Confirmed blocks were replaced. Both sides are attributed to pools. |
| reorg beyond window | ALERT | No common ancestor within the saved window. The window is reseeded. |
| explorer mismatch | ALERT | The explorer has a different block at our tip height for two consecutive checks. |
| node behind explorer | ALERT | The explorer is three or more blocks ahead for three consecutive checks. Partition, stall, or eclipse. |
| node unreachable | ALERT | REST did not answer for three consecutive runs. |
| pool share high | ALERT | One pool found 45 percent or more of the last 6 hours, with at least 40 blocks in them. Repeats at most every 6 hours per pool. |
| block rate step | ALERT | Blocks in the last 6 hours under 65 or over 150 percent of the prior day's pace. Skipped when a difficulty retarget falls inside either window. |
| orphan wins | ALERT | One pool won 3 or more depth-1 reorgs against other pools in 24 hours, which is what selfish mining looks like from outside. |
| unattributed share | ALERT | Blocks under solo, unknown or category labels at 30 percent or more of the last 24 hours, with at least 60 blocks. A pool that gives each miner its own gateway and payout address shows up here and nowhere else. Repeats at most once a day. |

Pool attribution matches the coinbase tag and payout addresses against
Kilombino's `pools-v2.json`, the list mempool.guide and mempool.kilombino.com
use. A pool named in the tag and paid in the coinbase wins. Otherwise the
first listed payout address names the block, then the tag. The first rule
matters for pools that pay their miners in the coinbase: a listed solo miner
is often the first output of a Lazarus block. `--reattribute` re-runs the
rule over the stored window after a list or rule change. Tags are
self-declared. Treat names as claims, not proof.

## Reward flow

The watcher keeps its own small index instead of asking an address indexer:
every coinbase output since the fork, about 8,000 entries, built once from
the raw blocks in half a minute and then extended one block at a time. Each
new block's inputs are checked against it, so every spend of a mining reward
is caught the minute it confirms.

From that it reports, per pool: blocks, BTC mined, matured, moved, held, and
the last movement with its shape. Payout means three or more outputs, sweep
means several rewards into one or two outputs, transfer means one reward to
one or two outputs. Moved means a coinbase output was spent. The chain shows
movement, not a sale.

It also reads who built each block's template from the coinbase layout the
DATUM gateway writes: height push, one tag push (primary, 0x0F, secondary,
0x00), a unique-id push of 3 bytes when the gateway runs standalone or 7 or
more when a DATUM pool is upstream, then the 14-byte extranonce push. That
gives three classes:

- **DATUM pool**: the miner's own gateway and node built the block. The pool
  only coordinated payout and could not have chosen the transactions.
- **Gateway, stratum v1**: the gateway software running standalone, so the
  node of whoever owns the payout address built the block. For a pool label
  that is the pool's node; for a solo label it is the miner's.
- **Other software**: a coinbase this tool does not recognize.

Per block the page shows the tags, transaction count, coinbase outputs,
reward, fees, and the header fields that say how it was mined: the ASIC
profile (low two bits of the flags byte), whether the gateway allowed the
hasher to roll the timestamp (flag bit 4) and the offset it recorded, whether
the Sia time slot (nonce3) carries the timestamp, and whether the xor mask
was used. Every BLAKE2b block has three nonce fields by design; per pool the template mix and how the reward leaves the
block (one output kept by the pool, two outputs, or paid directly to miners
in the coinbase).

It also merges labels that belong to one wallet. A label's own address is
paid in at least 90 percent of that label's blocks and takes more than half
of the coinbase in more than half of them, the way a pool that keeps the
reward or a solo miner is paid. A miner paid a few percent of nearly every
block of a pool that pays in the coinbase does not count, and neither does
a pool's fee output. A wallet is that address and every address spent
together with it; labels whose own addresses are in one wallet are merged.
A wallet's reward share is what its addresses were paid in every block,
whoever found it, over the reward of all blocks.

| Event | Level | Meaning |
|---|---|---|
| reward sweep | INFO | At least `--sweep-btc` BTC of rewards (default 10) moved into one or two outputs. |
| label overlap | ALERT | Two pool names with at least 100 blocks each turn out to share a wallet. |
| wallet share | ALERT | One wallet that holds the own address of two or more labels was paid a third or more of all block reward in the last 24 hours. |

`--no-rewards` turns all of this off.

Times on the page are shown in the viewer's own time zone: each timestamp
carries its epoch, and a few lines of script re-render them on load, zone
name included. Without JavaScript the page shows the server's zone, UTC by
default or whatever `--tz America/New_York` names. Hour buckets are whole
hours, so half-hour zones see labels like 13:30. Logs and the JSON files
always stay in UTC. Requires Python 3.9 for `zoneinfo`.

## Requirements

- Bitcoin Knots with `rest=1` in bitcoin.conf. REST is unauthenticated on
  localhost, so the watcher runs as any local user and needs no RPC cookie.
- Python 3.9 or later. Standard library only.
- Outbound HTTPS to mempool.guide and raw.githubusercontent.com. Without it,
  run with `--explorer ""` and live without the cross-check; attribution
  falls back to address prefixes.

## Install

```
cp reorg-watch.py ~/bin/
~/bin/reorg-watch.py --init
crontab -e
```

Add one line:

```
* * * * * $HOME/bin/reorg-watch.py --notify 'mail -s "reorg-watch ALERT" you@example.com' >> $HOME/reorg-watch.log 2>&1
```

`--notify` receives the alert text on stdin and in `$REORG_MSG`, so anything
that reads stdin works:

```
--notify 'mail -s "reorg-watch ALERT" you@example.com'
--notify 'curl -s -d @- https://ntfy.sh/your-topic'
```

A reorg alerts once. The explorer and node-unreachable conditions repeat
every 30 minutes while they persist. Nothing is printed on a quiet run, so
the cron log stays empty until something happens.

On testnet4 add `--rest http://127.0.0.1:48332/rest --floor 150308`.

### The other scripts

Everything reorg.watch runs is in this repository, apart from the node,
which runs [Plumb](https://github.com/plumb-node/plumb) (Bitcoin Knots plus
reviewed spam-policy filters). The page sections that read a state file get
it from these, each run from its own cron line:

```
* * * * *    $HOME/reorg-watch/forktips/chain-tips.py
* * * * *    $HOME/reorg-watch/forktips/tip-watch.py
*/5 * * * *  $HOME/reorg-watch/forktips/peer-crawl.py --limit 60 --threads 14 --timeout 10
35 * * * *   $HOME/reorg-watch/poolprobe/pool-site-watch.py
47 * * * *   $HOME/reorg-watch/poolprobe/pool-survey.py --out $HOME/.reorg-watch/pool-survey.json
* * * * *    flock -n $HOME/.reorg-watch/sv1-jobs.lock $HOME/reorg-watch/poolprobe/sv1-jobs.py
```

- `forktips/chain-tips.py` reads `getchaintips` over RPC and writes
  `chain-tips.json`, so branches the node saw but never switched to show up
  in the block tree. It needs RPC credentials in `~/.reorg-watch/rpc.conf`
  or the node's cookie.
- `forktips/tip-watch.py` polls the REST tip a few times a minute and
  rebuilds the page as soon as the height changes, instead of waiting for
  the next minute.
- `forktips/peer-crawl.py` connects once to each of the node's own peers and
  each address in the BLAKE2b seed file, sends a version and a `getheaders`,
  and compares the headers that come back with ours height by height
  (`peer-probe.py`, with `hdrv2.py` for the 164-byte header hash). It writes
  `peer-crawl.json` for the peer agreement panel.
- `poolprobe/` holds the pool survey described under Choosing a pool, and
  `pool-endpoints.json`, the hand-kept list of pool endpoints with the page
  and date each one was read from.
- `poolprobe/sv1-jobs.py` stays connected to every public stratum port the
  survey saw handing out work for this chain, one idle client per port that
  never submits a share, and remembers the header commitment of every job.
  A new block whose commitment a port handed out was built by the node
  behind that port, the pool's own, not a miner's. Each match teaches it the
  gateway's coinbase identity (tags, unique id, pool session id), written to
  `sv1-port-identities.json`; cesspool.lol reads that file to count such
  blocks toward the pool instead of "DATUM miners via" it. A job's
  commitment depends on the hasher's difficulty tier, which the gateway
  writes into the coinbase, so the client reconnects every ten minutes to
  walk the tiers again; `flock` keeps one copy running and cron restarts it.

Alert mail from `tip-watch.py` and `pool-site-watch.py` goes to the address
in `~/.reorg-watch/mailto`, one line. Without that file they mail nothing.
`datum-check.py` keeps its identity key in
`~/.reorg-watch/datum-check-keys.json` and creates it on first run; that file
stays private.

## Output

Everything lives in `~/.reorg-watch/` (change with `--state`):

- `reorg-log.md`: the human-readable log, written to be published as is.
  Heights, hashes, pool names, timestamps. No local paths.
- `events.jsonl`: one JSON object per event, for scripts.
- `pools.json`: next to the page, the "Choosing a pool" rows with their method text.
- `risk.json`: next to the page, the reversal-risk numbers and the state of the concentration checks.
- `state.json`: the saved window, one attribution record per block, and counters.
- `rewards.json`: every coinbase output since the fork and every transaction that spent one.
- `pools-v2.json`: cached pool list, refreshed every six hours.

`reorg-watch.py --report` prints the tip, the window, the explorer counters,
reorg counts for the last day and week, and the last ten events.

Cron log line and `reorg-log.md` entry from a test run. The saved state was
rewound onto a real stale block at 969652 plus one invented hash at 969653,
so the watcher saw a depth-2 reorg against the live chain:

```
2026-09-08 10:39:14Z ALERT reorg depth=2 heights=969652-969653 out=[AlphaPool,unknown (no block data)] in=[AlphaPool,AlphaPool] tip=969806
```

```
## 2026-09-08 10:39:14Z - reorg depth 2 (heights 969652-969653)
- Common ancestor: 969651 `000000000000000d3e9475cdde9a510754acf83047d22b647a9fdf47dce01e7d`
- Disconnected:
  - 969652 AlphaPool `000000000000000d65d4865e6639a6d1cc6d5f6c43e250c50664db2e10f60a2d` (11 tx, 2026-09-08 00:50:00Z)
  - 969653 unknown (no block data) `0000000000000000000000000000000000000000000000000000000000000000` (no block data on this node)
- Replaced by:
  - 969652 AlphaPool `0000000000000008290e8516e2d2594335bf486a5ec8fd4b0145e4dced856029` (11 tx, 2026-09-08 00:50:00Z)
  - 969653 AlphaPool `00000000000000006987397fc100f08aec2f24f710b36a1d1f36e69137100cb1` (4 tx, 2026-09-08 00:50:10Z)
- New tip: 969806 `000000000000000088cc70f5b95804bb184eba1d9c93500314ac249bb2057a88` (153 further blocks)
```

## Status page

`--html FILE` writes a self-contained page after every run, split into five
tabs. Reorgs, the tab the page opens on: node and explorer status, the block
tree, reversal risk and recent events. Pool share: the share ring, the strip
of recent blocks, blocks by pool for the last 24 hours with an hourly
breakdown, and reward by wallet. Rewards: reward flow since the fork, latest
blocks and recent reward movements. Choosing a pool: the hasher-facing table
and the endpoint survey. Method: how every column was decided, in plain text
for readers on phones; every column header and classification also says so
on hover or focus. The tabs are plain anchors, so a link to any section or
pool row opens the tab that holds it, and without JavaScript the sections
follow one another down the page as before.
Tables never scroll sideways: they use fixed layout with wrapping, and below
about 700px each row reflows into labeled lines. One file, no external
assets. Serve it from wherever you already serve static files.

The Pool share tab has a strip of the most recent blocks and a donut of pool
share over a window you pick, both in the mempool.space idiom. One colour set,
assigned to the day's top seven pools in a fixed order and reused by the strip
and the ring, so a pool reads the same in both; everyone else is grey. The
colours were checked with the data-viz validator for colourblind separation
and contrast in light and dark, and identity is carried by the legend and the
block labels, never colour alone.

Pool names are HTML-escaped on the way out. Coinbase tags are text the miner
chose and must never reach a browser raw.

### The block tree

An SVG of what the chain did. The kept chain runs along the top to the tip;
a branch that lost sits below the height it contested and dead-ends there
with a cross. Long uncontested runs collapse so the contested parts sit
together, and the most recent blocks are drawn one at a time, which is where
a new fork shows up first. The newest block is on the left, so a block's
parent is the column to its right. A block on the kept chain links to its
page on cesspool.lol, by height; a block that lost has no page there or on
the explorer, so it carries its hash on hover and no link. A branch
deeper than one block is drawn as a chain of its own: only its oldest block hangs off the common ancestor,
and only its tip carries the status badge and the cross.

It needs `chain-tips.json` in the state directory, from a separate
`getchaintips` reader. Two other sections work the same way: the pool
endpoint survey needs `pool-survey.json`, and the peer agreement panel needs
`peer-crawl.json`. A missing file renders nothing and leaves the rest of the
page alone.

### Reversal risk

Placed under the share ring. It turns the largest pool's share of recent
blocks into the probability that the pool could reverse a payment after a
given number of confirmations, using the Bitcoin whitepaper's formula with
Poisson attacker progress, and prints the smallest confirmation count with
odds under one percent and under a tenth of a percent at the 3-day share.
Reference rows at 40, 45 and 49 percent sit under the live row. The section
says on the page why it is there and what it assumes: the whole pool acting
as one attacker, and no other hashrate joining. At or above half it prints
that no count is safe. The state of the four concentration checks and the
time of the last such alert are shown under the table, and the same numbers
are written next to the page as `risk.json`.

### Choosing a pool

A table for someone deciding where to point a miner, built from
`pool-survey.json` and the coinbase index. The survey is made by three
scripts in `poolprobe/`:

- `pool-site-watch.py` reads each pool's own pages every hour and writes
  `site-endpoints.json`, every host:port and DATUM pubkey the pages show,
  with first and last seen times. It also mails when what the pages show
  differs from the hand-kept list. A host:port that some other page names
  for a listed pool (another pool's comparison table, or a page under
  `directories` in the list) is kept too, but only when exactly one listed
  pool already uses that domain; the survey probes it as unclaimed and the
  page marks it "named on another site".
- `pool-survey.py` probes every listed endpoint and every endpoint the pages
  show that the list lacks: one Stratum v1 `mining.subscribe` for a stratum
  port, whose job is matched to this chain, and one real DATUM handshake
  against the pool's published pubkey for a DATUM port. A stratum port that
  answers the subscribe without a job is also sent one `mining.authorize`
  with a throwaway worker, since some servers send work only after that. A pool's DATUM
  service reads "verified" only when that handshake completed within the
  hour; "published, failing" when it did not, with the reason.
- `datum-check.py` is the handshake itself: the signed, sealed hello a
  gateway sends (with the version 3 extension), the pool's reply opened with
  the session key and checked against the pool's signing key, then the
  session is closed. It runs libsodium through ctypes and keeps one
  long-lived identity so a pool sees a single client, not a new gateway
  every hour.

Rows are ordered by the path the probe found that hour, not by size. Pools
with a DATUM service and no stratum port on file handing out work for this
chain come first (largest first, since a larger pool pays more often). A
port that answers a subscribe but gives the throwaway worker no job, such as
a rental marketplace's door that serves registered rigs only, does not count
as a stratum path. Pools with a DATUM
service whose stratum ports also hand out work come next, smallest first:
every block found through a stratum port is built by the pool's node, so
the more of the network such a pool already finds, the more its stratum
ports concentrate template building. Stratum-only pools come last. The
tier is published in `pools.json` as `tier` (0 to 3) and `tier_label`.

Every pool can be reached two ways, and the table says what each path hands
the pool:

- **Public stratum v1 port.** The pool's node builds the block, always, so
  the hasher gives up the choice of transactions. Whether the pool also
  holds the reward is measured from its coinbases: one or two outputs with
  most of the value on one script means the reward is held and paid later,
  three or more means it is paid in the coinbase.
- **Own DATUM gateway.** The miner's node builds the block and the pool only
  sets the coinbase outputs. "Neither" means the block is the miner's and the
  reward arrives in the coinbase.

Fees are what each pool's own site says. The survey passes them through from
a `terms` object on each pool: `sv1_fee`, `datum_fee`, `payout`, with
`source` and `checked` (the date the page was read). They are self-reported
and the page says so. A pool whose site says its stratum path is closed
carries `sv1_closed` with the date and page, and the table says so even
while the port still answers.

The "Site vs probe" column puts each claim a pool's own page makes next to
what the probe found the same hour: a path the site calls closed (do its
ports still answer a subscribe and hand out work for this chain?), the
DATUM service it publishes (does a real handshake verify it?), and the
stratum ports the page lists (do they answer?). Ports a site calls closed
are kept in the list with `"closed": true` so they keep being tested, and on
those ports, as on any port that answers without a job, the probe also
authorizes a throwaway worker (a random address with no key behind it) and
watches whether the pool accepts it and keeps sending work. It never submits a share, so an answering port that takes a
worker proves the service is up and open, not that shares sent there are
still paid, and the page says so.

"What changed lately" above the table lists dated statements from the pools'
own pages (`changes` in the endpoint list) and what the chain shows: the
survey reads each pool's blocks day by day and reports the day its blocks
switched between being built by its own stratum server and through DATUM
gateways with the pool upstream, and the day its coinbase output count
changed size class, once the switch has held for a day.

A pool's actual payout behavior can be measured by pointing a small miner
of your own at it. List those in `canaries.json` in the state directory:

```json
[{"address_spk": "0014...", "pool": "Lazarus", "path": "sv1",
  "from": 1789500000, "to": null, "note": "Goldshell, one day"}]
```

`address_spk` is the hex scriptPubKey of a fresh address used for that
pool and path only. From then on every spend of that pool's coinbases is
checked against the list as it is indexed, and the table reports "paid in
the coinbase", "paid later, from the pool's coinbase", or "waiting", with
the height. The address itself is never rendered or published.

The same rows are written next to the page as `pools.json`, with the method
text, for other sites to use.

### Reloading

The page reloads when a block lands rather than on a timer. It polls
`tip.json`, a small file written next to the page after each render, so it
never advertises a tip the page does not yet show. A meta refresh at 600s
covers readers without JavaScript.
A red banner appears when the page is more than 15 minutes old, so a dead
generator is visible to readers instead of silent.

Serving the page behind a Content-Security-Policy needs `connect-src`.
Without it `connect-src` falls back to `default-src` and the browser blocks
the poll outright, with no visible error and no reloading. The footer shows
the Bitcoin Education Hub's icon, `site/beh-discord.png`; copy it next to the
page and allow images from the same origin:

```
connect-src 'self'; img-src 'self';
```

Both script tags carry `nonce="NONCE"`, a placeholder for a per-request
nonce, so the policy can drop `'unsafe-inline'` for scripts. With nginx,
stamp it in and allow only that nonce:

```
add_header Content-Security-Policy "...; script-src 'nonce-$request_id'; ..." always;
location / {
    sub_filter 'nonce="NONCE"' 'nonce="$request_id"';
    sub_filter_once off;
    try_files $uri $uri/ =404;
}
```

Without the substitution the attribute is inert and `script-src
'unsafe-inline'` works as before.

## How it decides

The state holds the hash of every height in a 400-height window. Each run
reads the tip from `chaininfo.json`, then walks down from the lower of the
old and new tip heights until a stored hash matches the node's hash at that
height. That is the common ancestor. Depth is the old tip height minus the
ancestor height. In the normal case the first comparison matches and the run
costs three REST calls.

Disconnected blocks are fetched by their old hashes. The node keeps stale
blocks it validated, and REST returns them with `confirmations: -1`, which
is what makes attributing the losing side possible. Blocks the node never
downloaded show as `unknown (no block data)`.

## Limits

- One node's view of what happened. The explorer cross-check adds a second
  vantage point, and the peer agreement panel adds more when its file is
  present. None of that helps with a losing block that never reached this
  node: if no peer relayed it, it cannot be reported.
- Polls once a minute. A reorg done and undone inside a minute is missed.
- Attribution is only as good as the pools list, and a coinbase tag can be
  spoofed. Payout addresses are harder to fake and are matched first, which
  has one known wart: a block whose coinbase pays a listed pool's address
  because that pool's operator won another pool's lottery is credited to the
  listed pool, not to the pool whose tag it carries.
- The template classes come from one piece of software's coinbase layout.
  A pool running something else lands in Other software even if it is a
  plain stratum v1 server.
- Depth-1 reorgs are noise at five-minute block intervals and are not alerts.
  Change that with `--alert-depth 1`.
- Anything deeper than the window is reported as beyond the window, without
  per-block attribution. Raise `--keep` if that bothers you; each height is
  one line of JSON.

## Testing

There is no test suite. What was run before the first release, against a
mainnet Bitcoin Knots 29.4.1 node:

- seed, then a quiet run;
- a simulated depth-2 reorg made by rewinding the saved state onto a real
  stale block, checking attribution of both sides and the notify hook;
- a fake explorer on localhost returning a wrong hash and a tip five blocks
  ahead, checking that the mismatch alert fires on the second run and the
  behind alert on the third;
- an unreachable explorer, checking that it stays quiet for ten runs;
- a run from a cron-like empty environment;
- a real mail delivery through a local postfix relay;
- the status page against a hostile pool name, checking it renders as text;
- the reward index against an independent scan of the same blocks (same
  spend count, same wallet clusters), and a reorg rollback that must drop and
  rebuild the affected heights without re-announcing old movements.

## License

MIT. See `LICENSE`. The knot mark in the status page header is the Bitcoin
Knots logo from the Knots repository (`src/qt/res/src/bitcoinknots-logo.svg`),
also MIT, designed by Kurtis Stirling, Blissmode, Skyler, and Steven Hay.
