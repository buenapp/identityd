# Benchmarks

Load testing for identityd with `identityd-bench` (`zig build bench`).

## Method

`identityd-bench` is an event-driven load generator. Its options:

- `--threads`: worker threads, each owning a born event port.
- `--connections`: non-blocking connections to the server socket per
  thread.
- `--depth`: requests in flight per connection, matched by request id.
- `--preload N`: first creates N identities with emails plus a membership
  graph (`N/64` groups of 64 members each under one root group) so the
  read workloads hit real data. Preload requests are pipelined (128 in
  flight per connection) and excluded from the measurements.
- `--preload-mode existing`: skips creating the data when an earlier run
  on the same daemon already did.
- `--passwords N`: gives N preloaded identities a password. The default
  is `min(preload, 256)` for `verify` and `get_scram_credential` and 0 for
  other workloads, so other preloads do not pay the hashing cost.
- `--totp N`: gives N preloaded identities a TOTP credential. The default
  is `min(preload, 256)` for `verify_totp` and 0 for other workloads.
- `--idle N`: opens N extra connections spread over the bench threads.
  They are monitored for EOF but never written to, and close with the
  measured connections at the end of the run.
- `--requests R`: bounds the measured run.
- `--duration-ms M`: when above 0, stops issuing new requests after M
  milliseconds instead of `--requests` and runs until in-flight requests
  complete; workers run up to `--duration-ms` with an epoll/kqueue timeout so
  they wake at the deadline. Default 0 (fixed request count).
- `--key-offset N`: initial `read_key` of every connection (default 0). Used to
  give `add_edge_new` fresh keys on repeated runs while keeping `key % preload`
  unchanged when N is a multiple of `--preload`.
- Mix workloads also record per-op latency histograms and append one
  `op_detail op=<name> samples=<n> p50_us=<p50> p99_us=<p99> p999_us=<p999>` line
  per op with samples to the report after the machine `run` line.
- `--tls HOST:PORT`, `--tls-cert PATH`, `--tls-key PATH`, `--tls-ca
  PATH`: connect over TCP with TLS 1.3 mutual authentication instead of
  `--socket`. The client is userland TLS with server certificate and host
  verification and never enables kTLS. The machine line adds `bench_cpu_ms`,
  `bench_cpu_us_per_req`, `tls_handshakes`, `tls_handshake_errors`,
  `tls_handshake_ms_p50`, `tls_handshake_ms_p99` and `tls_handshake_ms_max`.
- `--crypto-cost`: connects to nothing and times Argon2id hash and
  verify, SCRAM-SHA-256 derive and verify, and TOTP verification on the
  calling thread, with the daemon's default parameters or the
  `--argon2-*` and `--scram-iterations` overrides. The machine line keys
  are `<op>_ms_p50`, `<op>_ms_min`, `<op>_ms_max` and `<op>_per_s` for
  the Argon2id and SCRAM operations, and `totp_verify_us_p50`,
  `totp_verify_us_min`, `totp_verify_us_max` and `totp_verify_per_s`
  for TOTP.
- `--credential-crypto`: connects to nothing and times the real
  `credential_crypto.seal` and `open` functions with the credentials
  namespace, record key and AAD at 28, 100, 160 and 4096 plaintext bytes,
  for a typical 31-byte user id and the longest 200-byte identity id.
  Each operation is timestamped with `CLOCK_MONOTONIC` and exact
  nanosecond samples over 100000 operations (20000 at 4096 bytes) give
  nearest-rank p50 and p99. A clock-pair calibration and a batched loop
  show the timestamp cost does not dominate; a jemalloc
  `thread.allocated` delta reports record allocations. The machine line
  carries `id_kind`, `size`, `seal_p50_us`, `seal_p99_us`,
  `seal_open_p50_us`, `seal_open_p99_us`, `open_p50_us`, `open_p99_us`,
  `batch_mean_us`, `alloc_delta_bytes`, `clock_pair_ns_p50`,
  `clock_pair_ns_p99`, `clock_pair_ns_max` and the allocation probe
  delta.

Workloads:

- `get`: `get_identity` on a round-robin preloaded id.
- `email`: `lookup_by_email` on a round-robin preloaded email.
- `has_edge`: `has_edge` on an existing `member_of` edge.
- `has_path`: `has_path` from an identity to the root group over
  `member_of`, max depth 4.
- `create_delete`: one measured request creates an identity and deletes
  it, on a key space disjoint from the preload. `writes_per_s` counts
  the two writes of each successful pair.
- `delete_edges`: preloads `--requests` identities with
  `--edges-per-entity` edges each (to shared targets), then each measured
  request deletes one of them with `delete_identity`, which removes its
  edges in the same transaction. `edges_deleted_per_s` is the deletion
  rate times the edges per identity.
- `mix:get=90,has_edge=8,create_delete=2`: weighted random mix.
- `verify`: `verify_password` on a round-robin preloaded identity, so
  it requires a password preload. `err_verify_false` counts replies
  that came back false.
- `get_scram_credential`: `get_scram_credential` on a round-robin
  preloaded identity with a password, so it requires a password preload.
- `verify_totp`: `verify_totp` with the six-digit code `000000` on a
  round-robin preloaded TOTP identity, which normally answers false and
  exercises the credential read and TOTP verification path without a
  replay write. It requires a TOTP preload.

Connection setup is not measured: a connect refused by the kernel (a
full listen queue) is retried after a 1 ms pause, bounded at 2000 tries
per connection, and other connect errors fail the run as setup failures.
The machine line reports the total attempts as `connect_retries`, the
slowest worker's idle-connection open wall time as `idle_open_ms`, and
`idle_closed` counts idle connections the server closed during the run.

Output ends with one machine line of `key=value` pairs. `rps` counts
successful replies only; `errors` and the per-code `err_*` counters must
be zero in a healthy run (except `err_has_edges` where a run is meant to
be refused).

## Running

Build both binaries with the same optimize mode. The baseline and the
single-loop server with the writer thread are measured in
ReleaseFast, the thread-per-core server in ReleaseFast and
ReleaseSafe:

    zig build -Doptimize=ReleaseFast
    zig build bench -Doptimize=ReleaseFast

Confirm the build mode before trusting a number or a profile. A Debug or
ReleaseSafe daemon contains the safety panic messages and a ReleaseFast one
does not: `strings zig-out/sbin/identityd | grep -c "integer overflow"` is
0 only for ReleaseFast. A Debug profile shows
`DebugAllocator(.{ .stack_trace_frames = 6, ... })` frames.

Run the daemon and the bench pinned to disjoint CPU sets. On the 20-thread
host below: daemon on threads 0-7, a second (writing) bench on 8-11 when
measuring reads under writes, the measuring bench on 12-19:

    mkdir -p /var/tmp/identityd-bench
    cpuset -l 0-7 ./zig-out/sbin/identityd --config bench.conf &
    cpuset -l 12-19 ./zig-out/bin/identityd-bench \
        --socket /var/tmp/identityd-bench/identityd.sock \
        --threads 4 --connections 16 --depth 32 \
        --requests 500000 --preload 10000 --workload get

Run length and repetition:

- Read workloads: at least 500000 requests per run. Shorter runs (50000
  requests last about 0.15 s at these rates) varied by about 30 percent.
- Write workloads (`create_delete`, `mix`, `delete_edges`): at least
  20 s per run; the request count is chosen from the measured rate.
- Three runs per configuration; tables give `min / median / max`.

Daemon configuration (every other key at its default: max_connections
256, crypto_threads 2, map_size 64G, writer_batch 1024,
writer_dirty_keys 16384, delete_edges_max 1024; the baseline build has
map_size 256M and none of the writer keys):

    idctl keygen --out /var/tmp/identityd-bench/credential.key
    # add [credentials] key_file = /var/tmp/identityd-bench/credential.key
    [server]
    socket = /var/tmp/identityd-bench/identityd.sock
    [database]
    path = /var/tmp/identityd-bench/db

Hardware: Xeon E5-2620 v4, 20 threads at 2.10 GHz, 128 GiB RAM,
FreeBSD 15.1. Bench: 4 threads x 16 connections (64 connections total),
preload 10000 identities, 157 groups (root included) and 10156
`member_of` edges. Latency is in microseconds; the histogram has two
significant digits, so values such as 159999 are bucket bounds.

## Allocator

Release builds of the daemon (ReleaseSafe, ReleaseFast, ReleaseSmall) use
`std.heap.smp_allocator`; Debug builds keep the debug allocator for its
leak and double-free checks. Never benchmark a daemon that uses the debug
allocator in a release mode. Outside Debug it captures no stack traces
(`stack_trace_frames` defaults to 0), but when a request frees the only
live slot of a size class the slab is unmapped and mapped again on the next
request. On master `36ee53d` that slab churn cost about 19000 `mmap` plus
`munmap` calls per second (47 percent of DTrace samples) and held `get` at
20.5k to 23.3k rps instead of 391k to 510k at depth 32.

## Baseline: master `e0327e4`

One event loop thread does everything, including every LMDB commit and its
disk sync.

| workload | depth | rps | p50 | p99 | p99.9 | writes/s |
|---|---|---|---|---|---|---|
| get | 1 | 128926 / 135676 / 139506 | 479 | 749 / 889 / 929 | 1299 | |
| get | 32 | 464086 / 486857 / 512442 | 3599 | 5599 / 6799 / 10710 | 7399 | |
| email | 1 | 180861 / 188405 / 193653 | 319 | 519 / 579 / 699 | 839 | |
| email | 32 | 471115 / 692057 / 777052 | 2699 | 3899 / 5099 / 7699 | 5399 | |
| has_edge | 1 | 177097 / 193599 / 198828 | 309 | 469 / 569 / 669 | 929 | |
| has_edge | 32 | 613911 / 686882 / 871629 | 2999 | 3999 / 4399 / 4699 | 4799 | |
| has_path | 1 | 90854 / 102502 / 114279 | 559 | 1099 / 1299 / 1399 | 1599 | |
| has_path | 32 | 244626 / 245543 / 254917 | 7099 | 12999 / 13999 / 15999 | 13999 | |
| create_delete | 1 | 414 / 415 / 417 | 159999 | 189999 / 189999 / 196481 | 199999 | 829 / 830 / 834 |
| create_delete | 32 | 372 / 377 / 387 | 5399999 | 5699999 / 7199999 / 7699999 | 7749802 | 744 / 754 / 773 |
| mix | 1 | 16420 / 16485 / 16761 | 3499 | 11999 / 11999 / 11999 | 17999 | 666 / 669 / 680 |
| mix | 32 | 17813 / 18411 / 18704 | 109999 | 219999 / 229999 / 229999 | 269999 | 723 / 747 / 759 |

p50 and p99.9 are medians of the three runs. Runs: reads 500000 requests
(0.6 to 5.5 s), `create_delete` 11000 requests (26 to 30 s), `mix` 500000
requests (27 to 31 s).

## Writer thread with group commit

All writes go to one writer thread: it takes up to `writer_batch` queued
writes, applies each in a nested transaction, commits once (one disk sync
for the group) and routes the results back to the event loop. Reads stay
on the loop.

| workload | depth | rps | p50 | p99 | p99.9 | writes/s |
|---|---|---|---|---|---|---|
| get | 1 | 123983 / 127852 / 152685 | 449 | 769 / 829 / 1099 | 1199 | |
| get | 32 | 447007 / 483656 / 603139 | 3799 | 4499 / 6999 / 7199 | 7099 | |
| email | 1 | 150040 / 167324 / 170112 | 369 | 629 / 709 / 879 | 909 | |
| email | 32 | 561347 / 581804 / 776811 | 2999 | 3599 / 5499 / 5699 | 5899 | |
| has_edge | 1 | 165157 / 171334 / 197487 | 349 | 439 / 679 / 689 | 939 | |
| has_edge | 32 | 702361 / 781063 / 872373 | 2199 | 4199 / 4499 / 4899 | 5099 | |
| has_path | 1 | 123008 / 128138 / 144531 | 449 | 869 / 929 / 979 | 1199 | |
| has_path | 32 | 339093 / 394822 / 497409 | 4099 | 4899 / 8099 / 8399 | 8399 | |
| create_delete | 1 | 10920 / 11006 / 11218 | 5799 | 8499 / 8699 / 8999 | 15999 | 21841 / 22013 / 22436 |
| create_delete | 32 | 35437 / 38173 / 39907 | 60999 | 69999 / 69999 / 72999 | 92999 | 70873 / 76346 / 79813 |
| mix | 1 | 105455 / 109904 / 112932 | 439 | 5599 / 5699 / 5799 | 7699 | 4240 / 4419 / 4541 |
| mix | 32 | 329983 / 330000 / 333843 | 5699 | 19999 / 19999 / 19999 | 29999 | 13167 / 13168 / 13321 |

Runs: reads 500000 requests (0.6 to 4.1 s), `create_delete` 250000
requests at depth 1 (22 to 23 s) and 1000000 at depth 32 (25 to 29 s),
`mix` 2500000 requests at depth 1 (22 to 24 s) and 8500000 at depth 32
(25 to 26 s).

Against the baseline, writes rise from about 830 to 22000 per second at
depth 1 and from about 750 to 76000 at depth 32 (one disk sync per group
instead of one per write). `mix` rises from about 16500 to 110000 rps at
depth 1 and from 18400 to 330000 at depth 32. Reads are unchanged within
the run-to-run spread; the read path is the same single loop, which the
thread-per-core server spreads over cores.

### Read latency while writes run

`get` at depth 1 (4 x 16 connections, 500000 requests) alone and while a
second bench on CPUs 8-11 runs `create_delete` at depth 32 (1 x 16
connections) for the whole read run:

| build | get alone rps | get alone p99 | get under writes rps | get under writes p99 | p99.9 under writes | writes/s meanwhile |
|---|---|---|---|---|---|---|
| master | 125508 / 133582 / 133589 | 759 / 929 / 1099 | 8660 / 8897 / 9189 | 1199 / 1299 / 3899 | 769999 | 712 / 734 / 755 |
| S2 | 118582 / 128588 / 128981 | 819 / 829 / 1099 | 107967 / 121059 / 124701 | 1199 / 1299 / 1399 | 1799 | 43499 / 44539 / 44743 |

On master every commit stalls the loop: read throughput falls to about
7 percent and p99.9 to 0.77 s while 734 writes/s run. With the writer
thread the reads keep about 94 percent of their throughput, p99 moves from
0.83 ms to 1.3 ms and p99.9 stays under 2 ms while 44500 writes/s run.

### Delete with edges (`delete_edges`)

`delete_identity` of identities with N edges each, depth 1 (64 deletes in
flight), default `delete_edges_max` 1024:

| N | deletes/s | edges deleted/s | p50 | p99 | writer time per delete | requests (s per run) |
|---|---|---|---|---|---|---|
| 16 | 3076 / 3191 / 3239 | 49215 / 51052 / 51824 | 20999 | 32999 / 32999 / 32999 | 0.31 ms | 90000 (28 to 29) |
| 256 | 333 / 335 / 343 | 85311 / 85640 / 87710 | 179999 | 349999 / 349999 / 359999 | 3.0 ms | 7000 (20 to 21) |
| 1024 | 60 / 62 / 63 | 61433 / 63739 / 64175 | 1099999 | 1370430 / 1399999 / 1456776 | 16 ms | 2000 (32 to 33) |
| 1025 | refused: 2000 of 2000 `has_edges` | 0 | 6399 | 7380 / 7499 / 8499 | 0.1 ms | 2000 (0.2) |

Writer time per delete is the inverse of the deletion rate: the writer
applies ops one after another. A delete costs about 12 to 20 us per edge
(both keys of each edge plus a cursor seek per edge), so a delete at the
default limit holds the writer for about 16 ms, during which other writes
of its group wait. Above the limit the refusal costs about 0.1 ms (it
counts at most 1025 entries) and writes nothing. The 1025 runs are shorter
than 20 s: refusals write nothing, and a 20 s run would need 250 million
preloaded edges.

## Thread per core

The daemon thread accepts connections and hands each to one of
`server.workers` worker threads. Every worker runs its own event loop,
reads inside one LMDB read transaction per event batch, encodes replies in
place without allocating and writes each connection once per batch. Writes
still go to the single writer thread, whose completions return to the
submitting worker. Commit `dd4bae8`; every workload at 1, 2, 4, 8 and 16
workers, in ReleaseFast and in ReleaseSafe.

### Method

Changes from the baseline and writer-thread runs above:

- Daemon on CPUs 0-11 (`cpuset -l 0-11`), bench on 12-19. 16 workers on 12
  CPUs is oversubscribed (plus the daemon, writer and crypto threads).
- Bench: 8 threads x 8 connections (64 connections, as before), preload
  10000, depth 1 and 32.
- Daemon: `workers` as listed, `crypto_threads = 1`, every other key at its
  default.
- Reads: 2000000 requests per run at depth 1, 5000000 at depth 32.
- Writes: `create_delete` 160000 requests at depth 1 and 600000 at depth 32
  (19 to 28 s), `mix` 6000000 at depth 1 and 8000000 at depth 32,
  `delete_edges` 120000 deletes of identities with 16 edges each (24 to
  52 s; daemon restarted per run).
- The database is on ZFS (`vault/tmp`: lz4, `sync=standard`), not on UFS
  `/var/tmp` as in the baseline and writer-thread runs. Write rates
  therefore differ from the writer-thread tables; the control below
  compares the two servers under the same method.
- The host is shared with other work (FreeBSD 15.1-RELEASE-p2, same
  hardware as above).

Run lengths fall as throughput rises. Read runs last 19 to 23 s with one
worker at depth 1 but 2 to 4 s with 8 or 16 workers at depth 1 and 0.45 to
1.8 s at depth 32. `mix` at depth 1 lasts 11 to 15 s with 8 and 16 workers.
Those short runs carry more noise than the 20 s rule above allows; the
spread columns show it.

Build modes were checked on the binaries (`strings identityd | grep -c
"integer overflow"`: 0 for ReleaseFast, 1 for ReleaseSafe).

### Read scaling

`get`, median rps and median p99 (us):

| workers | ReleaseFast d1 | p99 | ReleaseSafe d1 | p99 | ReleaseFast d32 | p99 | ReleaseSafe d32 | p99 |
|---|---|---|---|---|---|---|---|---|
| 1 | 94109 | 1399 | 101425 | 1399 | 871696 | 5199 | 763054 | 6299 |
| 2 | 194968 | 709 | 190256 | 739 | 1468194 | 3099 | 1449893 | 2999 |
| 4 | 384293 | 449 | 443141 | 319 | 3279251 | 1599 | 2856372 | 1399 |
| 8 | 756884 | 189 | 669956 | 279 | 6339417 | 709 | 5596244 | 909 |
| 16 | 940885 | 139 | 807020 | 199 | 10866146 | 479 | 8014080 | 839 |

Reads scale with workers: at depth 1, 8 workers serve 8.0x (ReleaseFast)
and 6.6x (ReleaseSafe) the rate of one; at depth 32, 7.3x and 7.3x. From 8
to 16 workers the gain is smaller (12 CPUs). The other read workloads
follow the same curve (full tables below). One worker already serves `get`
at depth 32 about 1.8x faster than the single loop with the writer thread
(872k against 484k rps): no allocation per read, one read transaction per
batch and one write per connection per batch.

Over the whole matrix the workers handled 1251573750 reads with
`read_allocations=0` in all 744 worker reports (each worker counts the
allocations made while handling reads and logs them at shutdown) and
`internal=0`.

### Writes

`create_delete`, median writes/s:

| workers | ReleaseFast d1 | ReleaseSafe d1 | ReleaseFast d32 | ReleaseSafe d32 |
|---|---|---|---|---|
| 1 | 14382 | 14012 | 55171 | 50291 |
| 2 | 16239 | 14132 | 51452 | 48931 |
| 4 | 14126 | 14211 | 52376 | 48701 |
| 8 | 13445 | 13397 | 48380 | 44677 |
| 16 | 12696 | 12495 | 44109 | 43681 |

Writes do not scale with workers: one writer thread applies every write,
and a group's commit and disk sync bound the rate. From 1 to 16 workers the
rate falls by 11 to 12 percent at depth 1 and 13 to 20 percent at depth 32;
this was not profiled. At depth 32 `delete_edges` removes 61k to 78k edges
per second in ReleaseFast and 62k to 71k in ReleaseSafe (medians; 3.8k to
4.9k deletes per second).

`mix` at depth 32 stays at 340k to 400k rps for every worker count: 2
percent of its requests are writes, and a read waits for its own
connection's writes (read-your-writes), so group-commit latency sets the
rate. At depth 1 `mix` scales from 89k (1 worker) to 527k rps (16 workers).

### Control: one loop plus writer and thread per core under the same method

Interleaved `create_delete` runs of master `1ce6329` (one loop plus the
writer) and the thread-per-core build (ReleaseFast both), same filesystem,
CPU sets and bench shape; 220000 requests at depth 1 and 800000 at depth
32 (28 to 34 s):

| build | d1 writes/s | d1 p99 | d32 writes/s | d32 p99 |
|---|---|---|---|---|
| master `1ce6329` | 15165 / 15315 / 15983 | 11999 / 11999 / 11999 | 54742 / 56088 / 56332 | 95999 / 99999 / 109999 |
| S3, 1 worker | 15000 / 15348 / 15455 | 11999 / 11999 / 11999 | 52374 / 53732 / 53954 | 109999 / 109999 / 109999 |
| S3, 8 workers | 13411 / 13447 / 14824 | 12999 / 12999 / 13999 | 46480 / 47637 / 48057 | 109999 / 119999 / 129999 |

With one worker, thread per core writes as fast as one loop plus the
writer (within the spread at depth 1, about 4 percent lower at depth 32).
The lower rates than in the writer-thread tables (22k and 76k) come from
the method (ZFS instead of UFS), not from thread per core. With 8 workers
writes are 12 to 15 percent lower than with one.

### ReleaseSafe cost

Median ReleaseSafe rps divided by median ReleaseFast rps, per workload and
worker count:

- Reads at depth 1: 0.86 to 1.22; within the run-to-run spread.
- Reads at depth 32: 0.72 to 1.01, typically 0.85; the cost grows with the
  worker count (16 workers: 0.72 to 0.82).
- `create_delete`: 0.87 to 1.01; `delete_edges`: 0.81 to 1.06; `mix`: 0.89 to
  1.08.

Where the daemon is CPU-bound (reads at depth 32) bounds and safety checks
cost about 15 percent; where it waits on the disk (writes) or on round
trips (depth 1) the cost is lost in the noise.

### Against the exit targets

The exit targets: at least 250000 reads per second with p99 at most 1 ms,
at least 20000 writes per second, read p99 unchanged while writes run.

- **Reads: met** in both modes from 4 workers on, for every read workload
  at depth 1 (370k to 474k rps, p99 0.30 to 0.45 ms at 4 workers). `get`
  serves 384k (ReleaseFast) and 443k (ReleaseSafe) rps with p99 0.45 and
  0.32 ms at 4 workers, 757k and 670k with p99 0.19 and 0.28 ms at 8. At
  depth 32 (2048 requests in flight) p99 drops below 1 ms at 8 workers for
  `get`, `email` and `has_edge` (6.3M and 5.6M `get` rps) and at 16 for
  `has_path`.
- **Writes: met at depth 32, not at depth 1.** `create_delete` sustains 43k
  to 55k writes/s at depth 32 in both modes and every worker count. At depth
  1 (64 requests in flight) it reaches 12.5k to 16k: each connection waits
  for its group's commit and sync (p50 about 9 ms on this ZFS dataset), so
  64 connections cap the rate. The writer-thread server measured 22k at
  depth 1 on UFS, and the control shows it at 15k on this dataset, so the
  gap belongs to the disk sync, not to thread per core. Clients that
  pipeline writes reach the target.
- **Read p99 while writes run:** measured for the current server in
  [version 0.2.5](#version-025) below.

### Read transaction reset order

The matrix build (`dd4bae8`) resets a worker's read transaction before the
batch-end flush. The server resets it after the flush, the last point of a
batch that can dispatch a read (ARCHITECTURE.md section 3.1), and that
order adds no work per request. `get` at 4 and 8 workers with both orders
(same method; medians, rps / p99 us):

| build | workers | ReleaseFast d1 | ReleaseFast d32 | ReleaseSafe d1 | ReleaseSafe d32 |
|---|---|---|---|---|---|
| matrix (`dd4bae8`) | 4 | 384293 / 449 | 3279251 / 1599 | 443141 / 319 | 2856372 / 1399 |
| reset after flush | 4 | 430796 / 329 | 3628378 / 1399 | 433478 / 319 | 2693898 / 1799 |
| matrix (`dd4bae8`) | 8 | 756884 / 189 | 6339417 / 709 | 669956 / 279 | 5596244 / 909 |
| reset after flush | 8 | 794026 / 199 | 6373637 / 719 | 810545 / 179 | 5023237 / 979 |

The ReleaseSafe depth-32 medians of the second build are lower, so both
ReleaseSafe binaries were run interleaved at 8 workers (nine runs each,
15000000 requests per depth-32 run, about 2.7 s). `get` at depth 32 serves
a median of 5.44M rps (5.32M to 5.75M, p99 849 to 929 us) with the reset
before the flush and 5.44M (5.17M to 5.71M, p99 889 to 989 us) with the
reset after it: throughput is unchanged, and the p99 medians (919 and
959 us) differ by less than the spread. `read_allocations` is 0 in every
worker report.

### Full tables

ReleaseFast:

| workload | workers | depth | rps | p50 | p99 | p99.9 | writes/s or edges/s | errors |
|---|---|---|---|---|---|---|---|---|
| create_delete | 1 | 1 | 7042 / 7191 / 7264 | 8899 | 11999 / 11999 / 11999 | 15999 | 14084 / 14382 / 14527 | 0 |
| create_delete | 1 | 32 | 27439 / 27586 / 29613 | 81999 | 91999 / 93999 / 99999 | 111930 | 54878 / 55171 / 59226 | 0 |
| create_delete | 2 | 1 | 7840 / 8120 / 8339 | 7599 | 11999 / 11999 / 13999 | 22999 | 15679 / 16239 / 16678 | 0 |
| create_delete | 2 | 32 | 25214 / 25726 / 26073 | 84999 | 109999 / 119999 / 139999 | 126568 | 50428 / 51452 / 52146 | 0 |
| create_delete | 4 | 1 | 6831 / 7063 / 7145 | 9099 | 11999 / 11999 / 12999 | 16999 | 13661 / 14126 / 14290 | 0 |
| create_delete | 4 | 32 | 25294 / 26188 / 26196 | 82999 | 109999 / 109999 / 159999 | 179999 | 50588 / 52376 / 52391 | 0 |
| create_delete | 8 | 1 | 6632 / 6723 / 6889 | 9299 | 16999 / 17999 / 28999 | 99999 | 13264 / 13445 / 13777 | 0 |
| create_delete | 8 | 32 | 23540 / 24190 / 24881 | 87999 | 109999 / 119999 / 129999 | 128289 | 47080 / 48380 / 49763 | 0 |
| create_delete | 16 | 1 | 6282 / 6348 / 6367 | 10999 | 12999 / 12999 / 12999 | 16999 | 12565 / 12696 / 12735 | 0 |
| create_delete | 16 | 32 | 22054 / 22054 / 22217 | 91999 | 109999 / 109999 / 119999 | 123086 | 44108 / 44109 / 44434 | 0 |
| delete_edges | 1 | 1 | 2751 / 2968 / 2995 | 21999 | 35999 / 39999 / 109999 | 299999 | 44023 / 47480 / 47927 | 0 |
| delete_edges | 1 | 32 | 4819 / 4848 / 4885 | 429999 | 569999 / 589999 / 599999 | 609999 | 77096 / 77571 / 78161 | 0 |
| delete_edges | 2 | 1 | 2785 / 2789 / 2798 | 22999 | 35999 / 37999 / 38999 | 99999 | 44559 / 44629 / 44768 | 0 |
| delete_edges | 2 | 32 | 4739 / 4859 / 4989 | 419999 | 609999 / 649999 / 669999 | 679999 | 75832 / 77745 / 79829 | 0 |
| delete_edges | 4 | 1 | 2738 / 2778 / 3080 | 23999 | 36999 / 41999 / 46999 | 119999 | 43806 / 44447 / 49287 | 0 |
| delete_edges | 4 | 32 | 4669 / 4759 / 4897 | 429999 | 589999 / 609999 / 619999 | 628266 | 74702 / 76143 / 78355 | 0 |
| delete_edges | 8 | 1 | 2685 / 2776 / 2779 | 23999 | 34999 / 34999 / 34999 | 65999 | 42962 / 44415 / 44461 | 0 |
| delete_edges | 8 | 32 | 4517 / 4874 / 4930 | 429999 | 609999 / 609999 / 689999 | 650272 | 72269 / 77988 / 78879 | 0 |
| delete_edges | 16 | 1 | 2542 / 2618 / 2645 | 23999 | 35999 / 36999 / 38999 | 70999 | 40666 / 41881 / 42318 | 0 |
| delete_edges | 16 | 32 | 3786 / 3824 / 4023 | 539999 | 639999 / 685148 / 699999 | 685148 | 60582 / 61191 / 64364 | 0 |
| email | 1 | 1 | 100912 / 101310 / 105916 | 599 | 1299 / 1299 / 1399 | 1899 |  | 0 |
| email | 1 | 32 | 898512 / 924727 / 954425 | 1999 | 4399 / 4599 / 4699 | 6599 |  | 0 |
| email | 2 | 1 | 183010 / 190172 / 195638 | 289 | 779 / 789 / 799 | 1199 |  | 0 |
| email | 2 | 32 | 1584833 / 1613628 / 1879633 | 1099 | 2399 / 2999 / 3099 | 3799 |  | 0 |
| email | 4 | 1 | 442648 / 446607 / 447220 | 139 | 309 / 309 / 309 | 449 |  | 0 |
| email | 4 | 32 | 3229282 / 3614215 / 3709508 | 469 | 1199 / 1299 / 1399 | 1599 |  | 0 |
| email | 8 | 1 | 748622 / 775386 / 806269 | 75 | 179 / 179 / 179 | 269 |  | 0 |
| email | 8 | 32 | 6306426 / 6561899 / 7076130 | 279 | 599 / 649 / 709 | 799 |  | 0 |
| email | 16 | 1 | 909589 / 912306 / 935573 | 63 | 99 / 109 / 179 | 169 |  | 0 |
| email | 16 | 32 | 10012407 / 10051433 / 10603811 | 169 | 409 / 529 / 549 | 2299 |  | 0 |
| get | 1 | 1 | 89524 / 94109 / 102847 | 639 | 1399 / 1399 / 1599 | 2099 |  | 0 |
| get | 1 | 32 | 865740 / 871696 / 930520 | 2099 | 4899 / 5199 / 5299 | 6199 |  | 0 |
| get | 2 | 1 | 185959 / 194968 / 203675 | 299 | 699 / 709 / 769 | 1899 |  | 0 |
| get | 2 | 32 | 1405894 / 1468194 / 1471227 | 1299 | 2799 / 3099 / 3199 | 7199 |  | 0 |
| get | 4 | 1 | 366829 / 384293 / 415588 | 149 | 359 / 449 / 599 | 1599 |  | 0 |
| get | 4 | 32 | 2885721 / 3279251 / 3612888 | 509 | 1299 / 1599 / 1599 | 2099 |  | 0 |
| get | 8 | 1 | 756450 / 756884 / 762078 | 75 | 189 / 189 / 199 | 519 |  | 0 |
| get | 8 | 32 | 6325300 / 6339417 / 6745966 | 269 | 659 / 709 / 739 | 879 |  | 0 |
| get | 16 | 1 | 866968 / 940885 / 1011221 | 57 | 109 / 139 / 159 | 249 |  | 0 |
| get | 16 | 32 | 10805606 / 10866146 / 11045396 | 169 | 469 / 479 / 559 | 1999 |  | 0 |
| has_edge | 1 | 1 | 99393 / 102103 / 104234 | 589 | 1299 / 1299 / 1299 | 1699 |  | 0 |
| has_edge | 1 | 32 | 994922 / 1001061 / 1026453 | 1799 | 3599 / 3799 / 3799 | 5999 |  | 0 |
| has_edge | 2 | 1 | 185599 / 203083 / 205072 | 279 | 719 / 759 / 769 | 1099 |  | 0 |
| has_edge | 2 | 32 | 1564155 / 1775974 / 1833343 | 949 | 2299 / 2399 / 2899 | 3399 |  | 0 |
| has_edge | 4 | 1 | 421457 / 473532 / 494211 | 129 | 279 / 299 / 349 | 449 |  | 0 |
| has_edge | 4 | 32 | 3389588 / 3728217 / 3918208 | 459 | 979 / 1099 / 1199 | 1399 |  | 0 |
| has_edge | 8 | 1 | 720261 / 752416 / 788001 | 72 | 179 / 199 / 199 | 889 |  | 0 |
| has_edge | 8 | 32 | 6248115 / 6468934 / 7457062 | 279 | 569 / 689 / 709 | 1499 |  | 0 |
| has_edge | 16 | 1 | 563738 / 657550 / 776031 | 65 | 249 / 329 / 349 | 4699 |  | 0 |
| has_edge | 16 | 32 | 9068389 / 9286932 / 9525881 | 169 | 479 / 579 / 879 | 4399 |  | 0 |
| has_path | 1 | 1 | 90711 / 93250 / 100234 | 639 | 1399 / 1499 / 1499 | 2099 |  | 0 |
| has_path | 1 | 32 | 498641 / 501814 / 514387 | 3599 | 8099 / 8399 / 8599 | 13999 |  | 0 |
| has_path | 2 | 1 | 176169 / 183885 / 194437 | 299 | 789 / 819 / 849 | 1299 |  | 0 |
| has_path | 2 | 32 | 872261 / 940592 / 993632 | 1899 | 4399 / 4699 / 4999 | 14999 |  | 0 |
| has_path | 4 | 1 | 383801 / 405461 / 406345 | 149 | 339 / 359 / 389 | 529 |  | 0 |
| has_path | 4 | 32 | 1719817 / 1779405 / 1889008 | 969 | 2299 / 2499 / 2899 | 3399 |  | 0 |
| has_path | 8 | 1 | 498127 / 575852 / 670352 | 79 | 219 / 359 / 949 | 4399 |  | 0 |
| has_path | 8 | 32 | 3368510 / 3725502 / 3772592 | 449 | 1199 / 1399 / 1499 | 1699 |  | 0 |
| has_path | 16 | 1 | 738781 / 821907 / 832182 | 64 | 219 / 239 / 269 | 1899 |  | 0 |
| has_path | 16 | 32 | 5834252 / 5845347 / 5888402 | 239 | 669 / 679 / 929 | 13999 |  | 0 |
| mix | 1 | 1 | 84302 / 88877 / 89971 | 569 | 6099 / 6099 / 6199 | 8099 | 3384 / 3568 / 3612 | 0 |
| mix | 1 | 32 | 368805 / 369896 / 376297 | 4499 | 20999 / 20999 / 21999 | 33999 | 14793 / 14836 / 15093 | 0 |
| mix | 2 | 1 | 193729 / 199047 / 201758 | 189 | 4399 / 4899 / 4899 | 7299 | 7778 / 7991 / 8100 | 0 |
| mix | 2 | 32 | 387662 / 402565 / 414188 | 4099 | 19999 / 20999 / 20999 | 35999 | 15549 / 16147 / 16613 | 0 |
| mix | 4 | 1 | 318191 / 319115 / 320212 | 86 | 4899 / 4899 / 4999 | 7199 | 12774 / 12811 / 12855 | 0 |
| mix | 4 | 32 | 369676 / 370450 / 388073 | 4499 | 20999 / 21999 / 21999 | 36999 | 14828 / 14859 / 15565 | 0 |
| mix | 8 | 1 | 406155 / 431550 / 435721 | 49 | 4199 / 4499 / 4899 | 7299 | 16306 / 17325 / 17493 | 0 |
| mix | 8 | 32 | 347844 / 350398 / 359880 | 4799 | 21999 / 22999 / 22999 | 35999 | 13952 / 14054 / 14435 | 0 |
| mix | 16 | 1 | 505884 / 526897 / 544862 | 33 | 3699 / 3899 / 3899 | 5899 | 20309 / 21153 / 21874 | 0 |
| mix | 16 | 32 | 310941 / 352537 / 367060 | 5399 | 19999 / 21999 / 49999 | 34999 | 12472 / 14140 / 14723 | 0 |

ReleaseSafe:

| workload | workers | depth | rps | p50 | p99 | p99.9 | writes/s or edges/s | errors |
|---|---|---|---|---|---|---|---|---|
| create_delete | 1 | 1 | 6987 / 7006 / 7009 | 9199 | 11999 / 11999 / 11999 | 20999 | 13974 / 14012 / 14018 | 0 |
| create_delete | 1 | 32 | 24591 / 25145 / 25273 | 89999 | 109999 / 109999 / 129999 | 186545 | 49182 / 50291 / 50546 | 0 |
| create_delete | 2 | 1 | 6842 / 7066 / 7648 | 9099 | 11999 / 11999 / 18999 | 17999 | 13685 / 14132 / 15296 | 0 |
| create_delete | 2 | 32 | 24057 / 24466 / 25192 | 90999 | 119999 / 119999 / 129999 | 143221 | 48114 / 48931 / 50384 | 0 |
| create_delete | 4 | 1 | 6834 / 7106 / 7375 | 8999 | 11999 / 12999 / 12999 | 16999 | 13668 / 14211 / 14749 | 0 |
| create_delete | 4 | 32 | 23869 / 24350 / 25097 | 91999 | 109999 / 109999 / 119999 | 125957 | 47739 / 48701 / 50195 | 0 |
| create_delete | 8 | 1 | 6634 / 6698 / 6892 | 9599 | 12999 / 12999 / 13999 | 16999 | 13268 / 13397 / 13784 | 0 |
| create_delete | 8 | 32 | 21984 / 22338 / 23071 | 94999 | 129615 / 129999 / 129999 | 142402 | 43967 / 44677 / 46142 | 0 |
| create_delete | 16 | 1 | 6170 / 6248 / 6261 | 10999 | 13999 / 13999 / 13999 | 21999 | 12340 / 12495 / 12523 | 0 |
| create_delete | 16 | 32 | 21683 / 21840 / 22211 | 92999 | 109999 / 129999 / 129999 | 134451 | 43365 / 43681 / 44422 | 0 |
| delete_edges | 1 | 1 | 2571 / 2616 / 2623 | 25999 | 33999 / 36999 / 38999 | 61999 | 41129 / 41864 / 41967 | 0 |
| delete_edges | 1 | 32 | 4286 / 4424 / 4577 | 479999 | 649999 / 659999 / 699999 | 675062 | 68577 / 70781 / 73225 | 0 |
| delete_edges | 2 | 1 | 2439 / 2569 / 2579 | 25999 | 39999 / 41999 / 41999 | 64999 | 39020 / 41108 / 41258 | 0 |
| delete_edges | 2 | 32 | 4233 / 4278 / 4415 | 479999 | 639999 / 699999 / 719999 | 726852 | 67720 / 68445 / 70645 | 0 |
| delete_edges | 4 | 1 | 2503 / 2549 / 2597 | 25999 | 39999 / 42999 / 44999 | 81999 | 40047 / 40787 / 41559 | 0 |
| delete_edges | 4 | 32 | 3896 / 3903 / 3948 | 529999 | 699999 / 719999 / 729999 | 749999 | 62329 / 62440 / 63173 | 0 |
| delete_edges | 8 | 1 | 2469 / 2500 / 2553 | 25999 | 41999 / 43999 / 43999 | 93999 | 39498 / 39993 / 40854 | 0 |
| delete_edges | 8 | 32 | 3646 / 3938 / 3990 | 529999 | 709999 / 709999 / 729999 | 729999 | 58330 / 63002 / 63839 | 0 |
| delete_edges | 16 | 1 | 2303 / 2323 / 2340 | 27999 | 41999 / 42999 / 44999 | 69999 | 36845 / 37164 / 37435 | 0 |
| delete_edges | 16 | 32 | 3957 / 4035 / 4243 | 519999 | 698386 / 699999 / 709999 | 742234 | 63320 / 64561 / 67886 | 0 |
| email | 1 | 1 | 96515 / 97990 / 108398 | 609 | 1299 / 1399 / 1399 | 1899 |  | 0 |
| email | 1 | 32 | 707266 / 786723 / 787150 | 2199 | 4899 / 4999 / 6099 | 8899 |  | 0 |
| email | 2 | 1 | 181352 / 189792 / 194365 | 309 | 689 / 709 / 729 | 959 |  | 0 |
| email | 2 | 32 | 1610429 / 1626527 / 1801784 | 1099 | 2199 / 2399 / 2699 | 3999 |  | 0 |
| email | 4 | 1 | 405298 / 436217 / 452393 | 139 | 299 / 309 / 349 | 459 |  | 0 |
| email | 4 | 32 | 3005460 / 3213043 / 3337591 | 539 | 1299 / 1399 / 1599 | 1999 |  | 0 |
| email | 8 | 1 | 707041 / 752531 / 785085 | 74 | 189 / 189 / 219 | 699 |  | 0 |
| email | 8 | 32 | 5137326 / 5563355 / 6057714 | 279 | 839 / 899 / 909 | 1399 |  | 0 |
| email | 16 | 1 | 702570 / 813310 / 825139 | 61 | 159 / 169 / 219 | 2099 |  | 0 |
| email | 16 | 32 | 7812998 / 8258560 / 8332889 | 199 | 669 / 929 / 1099 | 4699 |  | 0 |
| get | 1 | 1 | 93793 / 101425 / 103328 | 589 | 1399 / 1399 / 1399 | 1999 |  | 0 |
| get | 1 | 32 | 697673 / 763054 / 812656 | 2299 | 6099 / 6299 / 6399 | 10999 |  | 0 |
| get | 2 | 1 | 185510 / 190256 / 208518 | 309 | 739 / 739 / 739 | 1099 |  | 0 |
| get | 2 | 32 | 1305441 / 1449893 / 1588161 | 1299 | 2799 / 2999 / 3699 | 5399 |  | 0 |
| get | 4 | 1 | 417533 / 443141 / 448671 | 129 | 309 / 319 / 329 | 489 |  | 0 |
| get | 4 | 32 | 2384294 / 2856372 / 2968167 | 609 | 1399 / 1399 / 2199 | 2099 |  | 0 |
| get | 8 | 1 | 667292 / 669956 / 702992 | 77 | 209 / 279 / 309 | 1799 |  | 0 |
| get | 8 | 32 | 5302427 / 5596244 / 5627721 | 299 | 839 / 909 / 989 | 1299 |  | 0 |
| get | 16 | 1 | 737572 / 807020 / 810765 | 57 | 189 / 199 / 229 | 1599 |  | 0 |
| get | 16 | 32 | 7091445 / 8014080 / 8331509 | 229 | 769 / 839 / 1099 | 4099 |  | 0 |
| has_edge | 1 | 1 | 91224 / 98923 / 105254 | 619 | 1299 / 1399 / 1499 | 1899 |  | 0 |
| has_edge | 1 | 32 | 760546 / 790252 / 873106 | 2199 | 4499 / 4999 / 5299 | 9199 |  | 0 |
| has_edge | 2 | 1 | 184172 / 185034 / 191578 | 319 | 709 / 719 / 769 | 1099 |  | 0 |
| has_edge | 2 | 32 | 1481880 / 1551752 / 1647161 | 1199 | 2299 / 2499 / 2599 | 3799 |  | 0 |
| has_edge | 4 | 1 | 424382 / 429903 / 454154 | 139 | 299 / 299 / 339 | 459 |  | 0 |
| has_edge | 4 | 32 | 2613624 / 2685183 / 2733343 | 609 | 1699 / 1899 / 1899 | 2199 |  | 0 |
| has_edge | 8 | 1 | 712391 / 730810 / 798041 | 76 | 179 / 189 / 199 | 289 |  | 0 |
| has_edge | 8 | 32 | 5164326 / 5581190 / 6239725 | 279 | 579 / 889 / 889 | 1199 |  | 0 |
| has_edge | 16 | 1 | 746212 / 799193 / 859527 | 65 | 129 / 139 / 149 | 849 |  | 0 |
| has_edge | 16 | 32 | 7002953 / 7182891 / 7317537 | 219 | 879 / 929 / 1499 | 6799 |  | 0 |
| has_path | 1 | 1 | 87620 / 88563 / 91748 | 669 | 1599 / 1599 / 1599 | 2099 |  | 0 |
| has_path | 1 | 32 | 380423 / 417715 / 426753 | 4299 | 9599 / 10999 / 10999 | 18999 |  | 0 |
| has_path | 2 | 1 | 155114 / 171349 / 171820 | 339 | 799 / 819 / 859 | 1299 |  | 0 |
| has_path | 2 | 32 | 779994 / 804793 / 809580 | 2299 | 4699 / 4799 / 5699 | 7399 |  | 0 |
| has_path | 4 | 1 | 361285 / 369558 / 376568 | 159 | 389 / 389 / 389 | 579 |  | 0 |
| has_path | 4 | 32 | 1334042 / 1397405 / 1505939 | 1199 | 3599 / 3799 / 3899 | 4699 |  | 0 |
| has_path | 8 | 1 | 660497 / 705288 / 729116 | 78 | 189 / 189 / 219 | 349 |  | 0 |
| has_path | 8 | 32 | 2782360 / 2880120 / 2900724 | 559 | 1799 / 1799 / 1899 | 3399 |  | 0 |
| has_path | 16 | 1 | 619592 / 769382 / 813098 | 62 | 229 / 279 / 319 | 1899 |  | 0 |
| has_path | 16 | 32 | 4095224 / 4236053 / 4304179 | 299 | 749 / 889 / 1199 | 25999 |  | 0 |
| mix | 1 | 1 | 84452 / 84558 / 84997 | 599 | 6299 / 6299 / 6399 | 8299 | 3390 / 3395 / 3412 | 0 |
| mix | 1 | 32 | 352287 / 357541 / 360257 | 4599 | 21999 / 21999 / 21999 | 34999 | 14130 / 14341 / 14450 | 0 |
| mix | 2 | 1 | 161248 / 176484 / 179912 | 229 | 5299 / 5499 / 5499 | 7399 | 6473 / 7085 / 7223 | 0 |
| mix | 2 | 32 | 363534 / 374528 / 380775 | 4399 | 20999 / 21999 / 21999 | 33999 | 14581 / 15022 / 15273 | 0 |
| mix | 4 | 1 | 318346 / 319503 / 322639 | 83 | 4999 / 4999 / 5099 | 7399 | 12780 / 12827 / 12953 | 0 |
| mix | 4 | 32 | 349505 / 364782 / 375136 | 4599 | 21999 / 21999 / 22999 | 34999 | 14018 / 14631 / 15047 | 0 |
| mix | 8 | 1 | 434230 / 468210 / 526268 | 48 | 2999 / 3799 / 4199 | 6599 | 17433 / 18797 / 21128 | 0 |
| mix | 8 | 32 | 335176 / 337421 / 343982 | 5399 | 21999 / 22999 / 22999 | 35999 | 13444 / 13534 / 13797 | 0 |
| mix | 16 | 1 | 536943 / 543686 / 549577 | 33 | 3799 / 3899 / 4099 | 5699 | 21556 / 21827 / 22063 | 0 |
| mix | 16 | 32 | 330589 / 337830 / 341562 | 5899 | 21999 / 21999 / 21999 | 34999 | 13260 / 13550 / 13700 | 0 |

p50 and p99.9 are medians of the three runs. `errors` excludes
`err_has_edges` and is 0 in every run.

### Writer dirty-key budget

LMDB cannot spill a parent transaction's dirty pages while a child
transaction runs, so a group of nested transactions can fail with
`MDB_TXN_FULL` once the parent holds too many dirty pages. The limit is
`MDB_IDL_UM_MAX` (131071) dirty-list entries; an overflow run (a value
larger than half a page) is one entry whatever its length. Measured with a
scratch program on the same host: a parent over a database of one million
keys, children of two puts each with random keys, until `MDB_TXN_FULL`:

| value size | keys before MDB_TXN_FULL |
|---|---|
| 200 bytes (4 keys per child) | 2049596 |
| 1500 bytes | 217092 |
| 3000 bytes | 111290 |
| 65000 bytes | 112526 |

The count depends on the child shape: a rerun with one put per child
reached about 130000 keys at 3000 bytes. The two-put shape above matches
the real ops and gives the lower bound. The worst case is about 111000
keys (one overflow run plus a leaf per key).
`writer_dirty_keys` defaults to 16384 (a factor of about 6.8 below) and
accepts at most 32768 (a factor of about 3.4). The writer counts the keys
the group has written plus the next op's written maximum and closes the
group before the op that would exceed the budget. The maxima per op:
create identity 5 keys, create group 3, add or remove edge 2, `set_handle`
3, delete identity `5 + 4 + 2 x delete_edges_max` (the document, four
index entries, the four credential type keys and both keys per edge),
delete group `3 + 2 x delete_edges_max`, `set_password` 2,
`upgrade_scram`, `set_totp` and `verify_totp` 1 each, `remove_credential`
4. An op whose maximum alone exceeds the budget runs alone. An op that
still meets `TxnFull` behind other ops is retried first in the next
group.

## Version 0.2.5

Daemon commit `a0142b7` (the commits after it change only the bench, the documents and the
version), measured against the previous release, master `7cc6217`.

### Method

- Hardware as above (Xeon E5-2620 v4, 20 threads, 128 GiB), FreeBSD 15.1-RELEASE-p6. The host
  was shared: unrelated jobs kept about six CPUs busy and the load average was 11 to 22
  throughout. Throughput and latency carry that noise. Daemon CPU time per request (user plus
  system seconds of the daemon from ps(1) before and after the run, divided by the requests) is
  much less sensitive to it and is the measure used to compare builds.
- Daemon on CPUs 0-11, measuring bench on 12-19 (8 threads x 8 connections). The runs with a
  second load (writes or password verifications) put the daemon on 0-7 and the second bench on
  8-11.
- Daemon: `workers` as listed, `crypto_threads = 1` except for the password runs (no thread
  keys: 6 workers and 2 crypto threads on 8 CPUs), every other key at its default; a fresh
  database on ZFS (`vault/tmp`, lz4, `sync=standard`) for every daemon start.
- Each daemon start is followed by an untimed run that creates the preload (10000 identities,
  157 groups, 10156 `member_of` edges); measured runs use `--preload-mode existing`.
- Reads: 2000000 requests at depth 1, 5000000 at depth 32. `create_delete`: 160000 at depth 1,
  600000 at depth 32. `mix:get=90,has_edge=8,create_delete=2`: 6000000 and 8000000. Three runs
  per configuration, five for the comparison with `7cc6217`; tables give medians, ranges are
  `min / median / max`.
- Build modes were checked on the binaries (`strings identityd | grep -c "integer overflow"`:
  0 for ReleaseFast, 1 for ReleaseSafe).
- Every run ended with `errors=0`, and every worker reported `internal=0`. In each of the 338
  worker reports `read_allocations` is at most the number of buffers that worker's pool
  allocated (at most 66, with one worker serving 64 busy connections): the first reads of a
  worker fill its buffer pool, and later reads allocate nothing.

### Against the previous release

`get`, 8 workers, five rounds with the two builds interleaved (ABBA), medians:

| build | mode | d1 rps | d1 p99 us | d1 CPU us/req | d32 rps | d32 p99 us | d32 CPU us/req |
|---|---|---|---|---|---|---|---|
| `7cc6217` | ReleaseFast | 940805 | 519 | 6.19 | 6375879 | 1499 | 1.14 |
| `a0142b7` | ReleaseFast | 948358 | 609 | 6.56 | 5216992 | 1999 | 1.34 |
| `7cc6217` | ReleaseSafe | 879276 | 649 | 6.77 | 4736391 | 2199 | 1.49 |
| `a0142b7` | ReleaseSafe | 903017 | 579 | 6.96 | 4524339 | 2299 | 1.56 |

At depth 1 throughput and latency are unchanged (3 to 6 percent more CPU per request). At depth
32, where the daemon is CPU-bound, ReleaseFast spends 18 percent more CPU per request and serves
18 percent fewer requests; ReleaseSafe spends 5 percent more.

The ReleaseFast depth-32 cost over the commits in between (mean daemon CPU per request of three
or four interleaved runs per commit, in several sessions):

| commit | CPU us/req |
|---|---|
| `7cc6217` | 1.22 |
| `549bc0f` (input, store and core fixes) | 1.21 to 1.27 |
| `464f9ac`, `43c2e66`, `930e815` (dispatch budget, input wiping, password requests) | 1.21 to 1.31 |
| `ca1c84b` (TOTP and credential removal requests) | 1.45 to 1.50 |
| `e344277`, `82aa848`, `4996fbb` (client and CLI work) | 1.37 to 1.43 |
| `a0142b7` (buffer pool, scratch replies, total connection limit) | 1.47 to 1.52 |

`ca1c84b` adds no code on the `get` path; it links compiler_rt into the daemon, whose byte-loop
`memcmp` then served LMDB's key comparisons. [Version 0.2.6](#version-026) has the hardware
counts and the fix.

### Read scaling

`get`, median rps / p99 (us); the 8-worker row is the comparison above:

| workers | ReleaseFast d1 | ReleaseSafe d1 | ReleaseFast d32 | ReleaseSafe d32 |
|---|---|---|---|---|
| 1 | 132678 / 1399 | 125072 / 1299 | 635535 / 8299 | 538325 / 9699 |
| 2 | 336318 / 469 | 313329 / 499 | 1234141 / 4299 | 970295 / 8999 |
| 4 | 549563 / 589 | 483285 / 699 | 2345551 / 2099 | 2045860 / 2699 |
| 8 | 948358 / 609 | 903017 / 579 | 5216992 / 1999 | 4524339 / 2299 |

The other reads at 8 workers, median rps / p99 (us):

| workload | ReleaseFast d1 | ReleaseSafe d1 | ReleaseFast d32 | ReleaseSafe d32 |
|---|---|---|---|---|
| `email` | 760759 / 669 | 685178 / 639 | 3393897 / 3999 | 2127066 / 7799 |
| `has_edge` | 912041 / 689 | 764981 / 749 | 5151648 / 3299 | 4227916 / 3499 |
| `has_path` | 847877 / 599 | 673143 / 759 | 2441563 / 3999 | 1554995 / 9299 |

### Writes

8 workers, `create_delete` writes/s (min / median / max) and p99:

| mode | d1 writes/s | d1 p99 | d32 writes/s | d32 p99 |
|---|---|---|---|---|
| ReleaseFast | 14435 / 14518 / 15561 | 16 ms | 41477 / 41718 / 45051 | 130 ms |
| ReleaseSafe | 13707 / 14272 / 14758 | 15 ms | 37685 / 39725 / 40200 | 140 ms |

`mix` serves 370472 (ReleaseFast) and 447895 (ReleaseSafe) rps at depth 1 and 368248 and
340356 at depth 32.

### Reads while writes run

Daemon on CPUs 0-7 with 6 workers. The measuring bench runs `get` at depth 1; during the second
measurement a second bench on CPUs 8-11 runs `create_delete` at depth 32 (4 threads x 8
connections). Medians:

| mode | `get` alone | `get` while writing | writes/s meanwhile |
|---|---|---|---|
| ReleaseFast | 796372 rps, p99 519 us | 742872 rps, p99 899 us | 45274 |
| ReleaseSafe | 802781 rps, p99 529 us | 686257 rps, p99 969 us | 40676 |

### Password work

Cost of one operation on one core (CPU 12, 20 runs, medians, `identityd-bench --crypto-cost`
with the daemon defaults):

| operation | ReleaseFast | ReleaseSafe |
|---|---|---|
| Argon2id hash (19456 KiB, 2 passes, 1 lane) | 67.8 ms | 74.6 ms |
| Argon2id verify | 65.8 ms | 72.2 ms |
| SCRAM-SHA-256 derive (4096 iterations) | 51.3 ms | 31.1 ms |
| SCRAM-SHA-256 verify | 50.9 ms | 30.8 ms |
| TOTP verify | 2.0 us | 4.2 us |

One core computes about 14 Argon2id hashes or verifications per second. SCRAM derivation used
`std.crypto.pwhash.pbkdf2`; [version 0.2.6](#version-026) explains its cost, the difference
between the modes and its replacement.

In the daemon (CPUs 0-7, 6 workers, 2 crypto threads, default parameters, 32 verifications in
flight) `verify_password` answers 20 (ReleaseFast) and 18 (ReleaseSafe) requests per second,
about 100 ms of daemon CPU each. Reads while a second bench keeps 64 verifications in flight,
medians:

| mode | `get` alone | `get` while verifying |
|---|---|---|
| ReleaseFast | 827729 rps, p99 509 us | 600759 rps, p99 1399 us |
| ReleaseSafe | 769657 rps, p99 579 us | 634365 rps, p99 1099 us |

### Idle connections

Daemon on CPUs 0-11 with 8 workers and `max_connections = 120000`; the bench runs `get` at depth
32 and opens 100000 more connections that never send (`--idle 100000`):

- Resident memory grows by 0.6 to 0.8 MiB (ReleaseFast, from 27.3 MiB) and by 0.3 to 0.5 MiB
  (ReleaseSafe, from 31.9 MiB) with the 100000 idle connections attached: they hold no buffers.
  The slot tables (132 bytes per slot, 120000 slots) are allocated and written at startup and
  are part of the base.
- Opening them from 8 bench threads took 0.87 to 1.37 s (73000 to 115000 accepts per second).
  The connects outran the acceptor: the kernel refused 2874 to 5894 of them when the listen queue
  overflowed (1.5 x `kern.ipc.soacceptqueue`, 4096 here), and the bench retried them.
- `get` with the idle connections attached (ReleaseSafe, 20000000 requests per run, about 5 s):
  3997323 rps (3421984 to 4225046), p99 2899 us, against 4289445 rps (4015377 to 4879311), p99
  2999 us without them, within the run-to-run spread. Runs of 5000000 requests start while the
  daemon is still accepting and show 25 to 32 percent less.

### Against the exit targets

- **Reads: met.** At depth 1, 250000 reads per second with p99 at most 1 ms from 2 workers
  (336318 and 313329 rps, p99 0.47 and 0.50 ms); 8 workers serve 948358 and 903017 rps with p99
  0.61 and 0.58 ms. At depth 32 p99 stays above 1 ms on this loaded host (2.0 and 2.3 ms at 8
  workers).
- **Writes: met at depth 32, not at depth 1.** 41718 and 39725 writes/s at depth 32; 14518 and
  14272 at depth 1, where each connection waits for its group's commit and sync.
- **Read p99 while writes run:** not unchanged. While 40676 to 45274 writes/s run on the same 8
  CPUs, `get` p99 rises from 0.52 to 0.90 and 0.97 ms and throughput falls 7 and 15 percent; p99
  stays under 1 ms.
- **Password work is priced:** about 70 ms of one core per Argon2id hash or verification at the
  defaults. While the crypto pool is saturated, reads keep 73 to 82 percent of their throughput
  and p99 rises to 1.1 to 1.4 ms.
- **Idle connections:** 100000 idle connections hold no buffers and add under 1 MiB of resident
  memory; each configured connection costs 132 bytes of slot table at startup.

## Version 0.2.6

Daemon commit `bb9c1d6`, measured against 0.2.5 (master `700e394`) on the host of the 0.2.5
section. Other jobs kept the load average between 7 and 21, so the comparisons rest on hardware
counts and daemon CPU time per request.

### Reads

From `ca1c84b`, a 0.2.5 commit, the `verify_totp` handler read the clock with
`std.time.timestamp()`. Its i128 division calls compiler_rt's `__divti3`, and linking that brings
in compiler_rt's weak `memcmp`, `memcpy`, `memmove` and `memset`, which then replace libc's for
every caller in the binary. LMDB's key comparison called that `memcmp`, a byte loop, for 30
percent of the instructions of a `get` in ReleaseFast. ReleaseSafe builds always link compiler_rt
(stack probes and the stack protector), so their LMDB always used it. 0.2.6 reads the clock with
64-bit arithmetic and installs its own key comparator on every namespace: LMDB's default order,
compared eight bytes at a time, whatever `memcmp` the binary links.

`get` at depth 32 with the daemon CPU-bound: 4 workers on CPUs 0-3, the bench with 8 threads x 8
connections on CPUs 4-13, 10000000 requests per run, a fresh database and an untimed preload per
daemon start, two runs per start, four rounds with the builds interleaved. Daemon process
counters (hwpmc, user mode) and daemon CPU time (user plus system, ps(1)) per request, medians
with the range in parentheses:

| build | mode | instructions | cycles | CPU us/req | rps |
|---|---|---|---|---|---|
| `930e815` | ReleaseFast | 3228 (3225 to 3236) | 1855 (1732 to 2018) | 0.90 (0.84 to 0.98) | 4291264 |
| `700e394` (0.2.5) | ReleaseFast | 4943 (4939 to 4952) | 2291 (2086 to 2806) | 1.11 (1.01 to 1.36) | 3339704 |
| `bb9c1d6` (0.2.6) | ReleaseFast | 3507 (3502 to 3526) | 1898 (1717 to 2201) | 0.92 (0.84 to 1.07) | 4042845 |
| `700e394` (0.2.5) | ReleaseSafe | 6297 (6295 to 6306) | 2480 (2353 to 2673) | 1.20 (1.14 to 1.30) | 3252970 |
| `bb9c1d6` (0.2.6) | ReleaseSafe | 4949 (4946 to 4953) | 2078 (2004 to 2238) | 1.00 (0.97 to 1.09) | 3821711 |

Against 0.2.5, a `get` executes 29 percent fewer instructions in ReleaseFast and 21 percent fewer
in ReleaseSafe and costs 17 and 16 percent less daemon CPU; throughput, which varied with the
host load, rose 21 and 17 percent. ReleaseFast is back to the cost of `930e815`, the last measured
commit before `ca1c84b`; the remaining 280 instructions per request are code 0.2.5 added after
it. `eb38df3`, between the two and not measured for 0.2.5, executes the same instructions as
`930e815` (3241 to 3257 per request with 8 workers), so the regression came with `ca1c84b`. The
comparator is now the hottest function of a `get`: 23 percent of the instructions in
ReleaseFast, 18 percent in ReleaseSafe.

### Password work

Cost of one operation on one core (CPU 12, `identityd-bench --crypto-cost --runs 20` with the
daemon defaults, two sessions with the builds interleaved; each cell gives both medians):

| operation | 0.2.5 ReleaseFast | 0.2.6 ReleaseFast | 0.2.5 ReleaseSafe | 0.2.6 ReleaseSafe |
|---|---|---|---|---|
| SCRAM-SHA-256 derive (4096 iterations) | 46.95, 46.81 ms | 2.74, 2.82 ms | 29.02, 29.46 ms | 2.71, 2.67 ms |
| SCRAM-SHA-256 verify | 46.94, 47.34 ms | 2.80, 2.81 ms | 28.97, 29.55 ms | 2.74, 2.68 ms |
| Argon2id hash (19456 KiB, 2 passes, 1 lane) | 54.9, 52.6 ms | 52.7, 53.1 ms | 62.0, 59.7 ms | 59.3, 60.1 ms |
| Argon2id verify | 55.9, 52.6 ms | 52.4, 52.5 ms | 60.9, 58.8 ms | 58.2, 59.3 ms |
| TOTP verify | 1.84, 2.01 us | 1.83, 1.92 us | 2.06, 2.03 us | 2.02, 1.97 us |

SCRAM derivation is about 17 times faster in ReleaseFast and 11 times faster in ReleaseSafe, and
faster than OpenSSL's PBKDF2-HMAC-SHA256 called from Python's `hashlib` on the same core (3.4
ms). It computes the keyed HMAC inner and outer SHA-256 states once per derivation and runs each
iteration as two compressions on 32-bit words. The old path, `std.crypto.pwhash.pbkdf2`, keyed
HMAC again for every iteration (four compressions instead of two) on Zig 0.15.2's software
SHA-256, the one used on CPUs without the SHA extensions such as this one. That code indexes its
256-byte message schedule array with a runtime index, and the compiler copies the whole array
for every such access: about 8500 instructions and 4000 cycles per 64-byte block, against 2700
and 700 with a rolling 16-word schedule. Both modes executed the same instructions per block;
only the cycles varied, from 1.9 to 3.0 us per block in either mode, consistent with the
difference between the modes in 0.2.5. Argon2id and TOTP are unchanged.

## Version 0.3.0

ReleaseSafe builds of 0.2.6 (merge commit `57e1260`, whose code matches `5bf633e`) against
release code `c9b756a` (master `fc37f40` plus version and document edits; `src/` and `build.zig`
identical to `fc37f40`). Both daemons use 4 workers and 2 crypto threads, default `map_size`,
default `max_connections` (except the TLS run), default Argon2id and SCRAM parameters. Both
builds contain the ReleaseSafe `"integer overflow"` runtime-check string (count 1). Measured on
the same 20-thread Xeon E5-2620 v4 host of the sections above, now running FreeBSD
15.1-RELEASE-p2. Databases are fresh on a local ZFS dataset (`compression=on`, `sync=standard`)
for every daemon start; each start runs an untimed preload and warm-up run that is excluded from
the daemon CPU delta, then one measured run with `--preload-mode existing`. The load generator is
one ReleaseSafe `identityd-bench` binary built from the release code, used for both daemons. The
0.2.6 daemon has no `[credentials] key_file`; the 0.3.0 daemon adds a provisioned key file outside
the database directory and `[client.<name>] uid` mappings. Both runs also map the same local uid.

Every daemon is pinned with `cpuset -l` to CPUs disjoint from the load generator; `cpuset -g -p`
verified the daemon mask at startup. Daemon CPU time per request is user plus system time from
`procstat -r <pid>` immediately before and after the measured bench run, divided by answered
requests, so it excludes preload and shutdown and is much less sensitive to host noise than
throughput. Runs pair the two builds in alternating order (0.2.6, 0.3.0 then 0.3.0, 0.2.6).
Every table cell is `median (min to max)` of the runs named for that workload. Every reported run
finished with `errors=0`, every worker reported `internal=0` and every daemon exited 0 on SIGTERM.
An earlier full pass during a system backup and external compile burst (1-minute load average up
to 96) was excluded from these tables. The numbers below are one clean session plus four more
`get` rounds run afterwards, with no runs from those dropped.

Method per workload:

| Workload | Daemon CPUs (`cpuset -l`) | Bench CPUs | Bench shape | Preload | Requests per run | Runs |
|---|---|---|---|---|---|---|
| `get` Unix depth 32 | `0-3` | `4-13` | 8 threads x 8 conns, depth 32 | 10,000 | 10,000,000 | 8 runs per build (4 rounds from the main session plus 4 interleaved rounds after) |
| `create_delete` depth 1 | `0-11` | `12-19` | 4 threads x 16 conns, depth 1 | 10,000 | 100,000 (pairs) | 5 pairs (10 runs) |
| `add_edge_new` depth 1 | `0-11` | `12-19` | 4 threads x 16 conns, depth 1 | 10,000 | 100,000 | 5 pairs (10 runs) |
| `verify` | `0-11` | `12-19` | 4 threads x 4 conns, depth 4 | 100 identities, 16 passwords | 80 | 5 pairs (10 runs) |
| `get_scram_credential` depth 32 | `0-11` | `12-19` | 4 threads x 16 conns, depth 32 | 10,000 identities, 256 passwords | 3,000,000 | 4 pairs (8 runs) |
| `get` TLS depth 32 (0.3.0) | `0-7` | `12-19` | 8 threads x 8 conns, depth 32 | 10,000 | 5,000,000 | 4 fresh runs |

1-minute load average before and after measured runs ranged from 8.7 to 18.8 (5-minute average
12.9 to 19.9) for the main session's write and credential runs, and from 12.3 to 29.5 (5-minute
16.2 to 20.9) across all 8 `get` rounds. Measured run durations (bench-reported seconds) were
10.3 to 16.5 s for `create_delete` and 11.2 to 13.4 s for `add_edge_new`, 3.5 to 3.8 s for
`verify`, 1.2 to 3.0 s for `get_scram_credential`, and 2.4 to 10.2 s for `get` depth 32 (most under
3.7 s; two 0.2.6 runs hit external stalls at 9.4 and 10.2 s).

### `get` at depth 32 over the Unix socket

| build | rps | p50 us | p99 us | Daemon CPU us/req |
|---|---|---|---|---|
| 0.2.6 (`57e1260`) ReleaseSafe | 3371806 (977883 to 4175428) | 459 (199 to 479) | 2599 (979 to 45999) | 1.10 (0.95 to 1.34) |
| 0.3.0 (`c9b756a`) ReleaseSafe | 2756036 (1836493 to 3473370) | 494 (359 to 549) | 2899 (1299 to 11999) | 1.17 (1.12 to 1.26) |

Paired throughput ratios between the two runs of each round range from 0.65 to 2.58
(median 0.84), and paired CPU deltas per request have median +0.09 us (-0.17 to +0.22).
Ranges overlap widely under the observed load swings (1-minute load up to 29.5):
throughput medians move with external contention rather than showing a clean `get`
regression. `get` decrypts no credentials and writes no audit records, so credential
encryption and audit logging do not sit on its request path; the paired CPU difference
is small and inside the run ranges.

### Writes at depth 1 (`create_delete` and `add_edge_new`)

Latency percentiles are in microseconds. `create_delete` throughput is individual write
operations per second (`writes_per_s`); its pair count per second is half that (`rps`).

| Workload | Build | Throughput/s | p50 us | p99 us | p99.9 us | Daemon CPU us/req |
|---|---|---|---|---|---|---|
| `create_delete` | 0.2.6 | 16034 (15361 to 19426) | 8199 (5799 to 8299) | 12999 (11999 to 21999) | 25999 (20999 to 64999) | 90.37 (67.15 to 93.40) |
| `create_delete` | 0.3.0 | 13215 (12101 to 16580) | 9699 (6599 to 10999) | 14999 (13999 to 26999) | 23999 (20999 to 109999) | 115.77 (82.50 to 122.74) |
| `add_edge_new` | 0.2.6 | 8567 (8119 to 8901) | 7399 (6999 to 7699) | 13999 (12999 to 15999) | 36999 (18999 to 49999) | 97.29 (91.08 to 103.48) |
| `add_edge_new` | 0.3.0 | 7588 (7477 to 7984) | 8499 (7999 to 8599) | 13999 (12999 to 14999) | 26999 (24999 to 28999) | 114.39 (108.41 to 118.21) |

Paired comparisons (0.3.0 relative to or minus 0.2.6 in the same pair):

| Workload | Paired throughput ratio median (range) | Paired p50 delta us median (range) | Paired p99 delta us median (range) | Paired CPU us/req delta median (range) |
|---|---|---|---|---|
| `create_delete` | 82.42% (75.25% to 89.69%) | +1700 (+800 to +2700) | +3000 (-8000 to +7000) | +25.4 (+15.1 to +43.5) |
| `add_edge_new` | 89.14% (85.25% to 93.19%) | +800 (+600 to +1500) | 0 (-2000 to +1000) | +17.7 (+11.1 to +23.3) |

Writes are slower in 0.3.0. 0.2.6 commits graph and credential changes with one group commit and
one disk sync per batch. 0.3.0 also builds and encodes audit records for each mutation, appends
them to the `audit` namespace with block Bloom filter and `audit_meta` updates inside the same
commit group, and encrypts credential records. That adds writer encoding and LMDB page work and
more dirty pages flushed and synced at commit, which lengthens group commit and the depth-1 wait
for a group slot (median CPU per answered request rises about 18 to 25 us). Group commit still
performs one commit sync per batch rather than a sync per request; `create_delete` p99.9 is wide
on both builds (21,000 to 110,000 us) and its median difference is not stable on this host. The
ratios here sit in line with the audit write path acceptance section against its pre-audit
control (`b458677`), where `create_delete` reached 82.5 to 84.6 percent and `add_edge_new`
85.4 to 93.8 percent of control throughput. The write cost is accepted for 0.3.0 and nothing was
tuned for it.

### `verify` and `get_scram_credential`

`verify` (depth 4, 16 connections) is limited by Argon2id hashing on 2 crypto threads, so latencies
are queue waits on 64 requests in flight. `get_scram_credential` is at depth 32. Latencies below
are microseconds for `get_scram_credential` and milliseconds for `verify`.

| Workload | Build | rps | p50 | p99 | Daemon CPU per request |
|---|---|---|---|---|---|
| `verify` | 0.2.6 | 22 (21 to 23) | 1900 ms (1800 to 2100) | 2967 ms (2903 to 3061) | 91.15 ms (88.76 to 95.28) |
| `verify` | 0.3.0 | 22 (22 to 23) | 1800 ms (1700 to 1900) | 2927 ms (2824 to 2999) | 89.41 ms (87.41 to 90.48) |
| `get_scram_credential` | 0.2.6 | 2303158 (1852110 to 2451001) | 709 us (689 to 739) | 2249 us (1799 to 7999) | 1.72 us (1.60 to 1.88) |
| `get_scram_credential` | 0.3.0 | 1049302 (989404 to 1140658) | 1699 us (1599 to 1799) | 4499 us (4199 to 4899) | 3.80 us (3.50 to 4.00) |

`verify` is unchanged within run spread: Argon2id (~90 ms of CPU per verification) dwarfs the
credential open cost. `get_scram_credential` is about half as fast in 0.3.0: paired throughput
ratio median is 47.05% (range 42.83% to 54.33%), p50 rises by 980 us median (+910 to +1,080 us)
and daemon CPU rises by 2.00 us per request median (+1.90 to +2.27 us). That cost is
XChaCha20-Poly1305 opening of the stored SCRAM record on each worker read (tag verification and
decryption of a 100-byte record with 45-byte overhead); 0.2.6 read the plaintext record without
decryption. It matches the credential encryption section above, which measured 47.6% of control
throughput at depth 32 and a 1.70 us CPU increase against its pre-encryption control.

### `get` over TLS at depth 32 (0.3.0 only)

Server `ktls = require` (server-side kernel TLS offload active), 4 handshake threads,
`max_connections = 4096`, on CPUs `0-7`; `identityd-bench` uses userland TLS 1.3 (no client kTLS)
with the throwaway test PKI on CPUs `12-19`. 1-minute load average before and after runs was
13.99 to 14.37; runs took 3.1 to 3.4 s and each completed with `errors=0`, 64 TLS handshakes per
run and 0 handshake errors. 0.2.6 is not measured over TLS because 0.2.6 has no TCP listener.

| build | rps | p50 us | p99 us | p99.9 us | Daemon CPU us/req |
|---|---|---|---|---|---|
| 0.3.0 ReleaseSafe | 1570174 (1483249 to 1616664) | 1249 (1199 to 1299) | 2549 (2399 to 2999) | 8249 (7399 to 14999) | 2.25 (2.05 to 2.30) |

The throughput median sits within the run range of the earlier TLS depth-32 `get` measurement
above (median 1,629,668 rps, range 1,310,361 to 1,657,359 at 1-minute load 15.1 to 17.1); p99 is
lower here (median 2,549 us against 9,799 us there). Throughput is below Unix
`get` depth 32 because TLS record encryption, userland client TLS and connection handover cost
extra worker CPU (2.25 us versus about 1.17 us per request on Unix in these runs).

### What was not measured

- ReleaseFast builds, `hwpmc` instruction or cycle counts, depth-1 `get` and depths above 1 for
  writes were not run here.
- `set_password` throughput, `mix`, large datasets (1,000,000 identities), concurrent
  read-while-write or read-while-backup loads, and backup/restore durations were not run here
  (earlier sections cover them on their own baselines).
- Local `--crypto-cost` and `--credential-crypto` micro-benchmarks were not repeated; the seal,
  open and hash timings above are cited from those earlier sections.
- TLS `get` has no 0.2.6 comparison (no TCP listener in 0.2.6) and TLS writes were not run.

## Credential encryption (0.3.0)

This section reports the implementation benchmark for the design in
[doc/design/credential-encryption.md](design/credential-encryption.md).
The design-time prototype figures in section 9 of that document are kept
separate from these implementation results.

### Method

- Builds: ReleaseSafe. Control is master commit `1fe9294`, the last version
  before mandatory credential encryption. The new build is the branch head
  on the same host. Both daemons use 4 workers and 2 crypto threads with the
  default `max_connections`, `writer_batch`, `writer_dirty_keys` and
  `delete_edges_max`. The new daemon adds `[credentials] key_file`; the
  control has no such setting.
- Host: the shared Xeon E5-2620 v4 20-thread FreeBSD 15.1 host of the
  sections above. One-minute load averages were about 4.2 to 8.5 during the
  request runs (per-run values are in the run logs), and 5.9 to 6.1 with
  two-minute values around 7 to 9 during the local credential benchmark.
- Request runs: daemon pinned with `cpuset -l 0-7`, bench pinned with
  `cpuset -l 12-19`. Both sides use the same client binary built from the
  new branch, the same preload arguments and the same measured arguments.
  Each side's database is preloaded once, then the daemon is restarted on
  existing data for every measured run so daemon CPU excludes preload.
  Runs alternate control, new, control, new; three runs each, five for
  `has_edge` depth 1 where the first three-run spread was large. Daemon CPU
  per request is process user plus system time from `wait4` rusage divided
  by answered requests. All runs had `errors=0` and worker `internal=0`.
- Local credential timing (`--credential-crypto`): ReleaseSafe client on
  CPU 12, five runs, exact nanosecond samples via `clock_gettime(CLOCK_MONOTONIC)`
  for 100000 operations at 28, 100 and 160 bytes and 20000 at 4096 bytes,
  for a typical 31-byte user id and the longest 200-byte identity id. Each
  operation pair records timestamps around `seal` and around `open`; p50
  and p99 are nearest-rank percentiles of the sorted samples. The clock
  pair calibration is two consecutive timestamp calls; the batched mean
  times 1/10 of the sample count between one timestamp pair. Allocations
  are the jemalloc `thread.allocated` byte-counter delta over the measured
  loop; the two-read probe delta is reported too.
- Local CPU timing (`--crypto-cost --runs 20`): each build runs its own
  ReleaseSafe `identityd-bench` on CPU 12, alternating control and new,
  four runs each.

### Seal and open

Times in microseconds. Each cell is min / median / max over five runs;
spread is `(max - min) / median`. `alloc_delta_bytes` was 0 in every case
and run, and the allocation probe delta was 0 in all five runs.

| id kind | size | seal + open p50 | spread | open p50 | open p99 | spread | batch mean | alloc bytes |
|---|---|---|---|---|---|---|---|---|
| typical | 28 | 1.616 / 1.866 / 3.303 | 90.4% | 0.824 / 0.928 / 1.693 | 1.019 / 1.271 / 2.226 | 95.0% | 1.601 / 1.878 / 1.926 | 0 |
| typical | 100 | 1.900 / 2.470 / 2.525 | 25.3% | 0.941 / 1.219 / 1.271 | 1.187 / 1.606 / 1.754 | 35.3% | 1.976 / 2.357 / 2.541 | 0 |
| typical | 160 | 1.905 / 2.078 / 2.096 | 9.2% | 0.927 / 1.027 / 1.058 | 1.205 / 1.514 / 1.718 | 33.9% | 1.991 / 2.184 / 2.207 | 0 |
| typical | 4096 | 18.169 / 18.983 / 20.370 | 11.6% | 9.059 / 9.472 / 10.184 | 25.135 / 26.031 / 26.297 | 4.5% | 19.385 / 21.442 / 23.197 | 0 |
| longest | 28 | 1.646 / 1.806 / 2.329 | 37.8% | 0.828 / 0.907 / 1.177 | 1.044 / 1.114 / 1.958 | 82.0% | 1.823 / 1.858 / 2.305 | 0 |
| longest | 100 | 2.149 / 2.259 / 2.905 | 33.5% | 1.059 / 1.121 / 1.461 | 1.320 / 1.608 / 1.977 | 40.9% | 2.338 / 2.488 / 2.558 | 0 |
| longest | 160 | 2.195 / 2.376 / 2.403 | 8.8% | 1.091 / 1.190 / 1.213 | 1.346 / 1.443 / 2.235 | 61.6% | 2.314 / 2.536 / 3.160 | 0 |
| longest | 4096 | 18.525 / 19.863 / 24.697 | 31.1% | 9.269 / 9.598 / 12.343 | 25.394 / 26.284 / 27.173 | 6.8% | 19.875 / 22.483 / 24.868 | 0 |

Clock calibration ranged p50 38 to 51 ns, p99 48 to 56 ns, and maximum
17.6 to 20.4 us over the five runs. The clock pair p50 is below 3.5
percent of the smallest per-operation p50 and the p99 is below 5 percent
of the smallest open p99, so the timestamp calls do not dominate the
measured operations. The batch mean matches the per-operation p50 within
the run spread for the small records and within 13 percent at 4096 bytes;
the large calibration maximum shows host preemption can add tens of
microseconds to individual samples, which is also the source of the p99
tails and run spread below.

Against the section 9 targets:

- **p50 seal + open: met.** Every run is at most 4 us for sizes at most
  160 bytes (largest 3.303 us) and at most 40 us for 4096 bytes (largest
  24.697 us, median 18.983 and 19.863 us).
- **p99 open: met for sizes at most 160 bytes, missed for 4096 bytes.**
  Small records had p99 at most 2.235 us in every run against 3 us.
  At 4096 bytes the five runs were 25.135 to 26.297 us (median 26.031) for
  the typical id and 25.394 to 27.173 us (median 26.284) for the longest,
  against 25 us; two runs of each met it. The open p50 is 9.5 to 9.6 us,
  so the tail is host scheduling and preemption (clock calibration maxima
  17.6 to 20.4 us), not the operation cost.
- **Spread within 25 percent: missed on this shared host.** Several cases
  have wider run-to-run spread, listed in the table, including the
  typical 28-byte p50 and the p99 tails. Some cases were within 25 percent
  (typical 160 and 4096 p50, longest 160 and 4096 p50), but the target is
  not consistently met with the host load present in these five runs.
- **Zero allocations in record functions: met.** The jemalloc
  `thread.allocated` delta was 0 for all 40 case-runs and the probe delta
  was 0 in all five runs.

### Local hash code

Four alternating runs each on CPU 12, medians with min / max:

| operation | control 1fe9294 | new |
|---|---|---|
| SCRAM-SHA-256 verify | 2.6285 ms (2.575 / 2.760) | 2.537 ms (2.435 / 2.623) |
| TOTP verify | 1.883 us (1.766 / 1.973) | 2.155 us (1.977 / 2.204) |

SCRAM verify did not rise; the new local SHA-256 PBKDF2 wipes the
message/schedule buffer once per derivation instead of once per
compression block and is slightly faster than control median. TOTP verify
is 0.27 us (14 percent) above control because the custom SHA-1/HMAC path
wipes its pad blocks, state and rolling schedule; its rolling 16-word
schedule and unrolled rounds were already applied. The memory probe on
the final head, including XOR 0x5c and 0x36, password, salted password,
SCRAM stored/server keys and Argon2id text, found 0 matches in all eight
stages. The daemon CPU of `--crypto-cost` for Argon2id stayed within the
control spread (median verify 56.9 and 57.2 ms).

### Request benchmarks

Depth 1 and depth 32 use 4 threads x 16 connections unless marked 1c
(one thread, one connection, supplementary uncontended service latency).
Depth 1 `get_scram_credential` and `verify_totp` use 200000 and 200000
requests; `verify` uses 4 threads x 4 connections, depth 4, 80 requests
and preload 100 identities with 16 passwords. Ranges are min / median /
max of three alternating runs. The control has no key file; all other
configuration and preload arguments match.

| workload | control | new | difference / ratio | target result |
|---|---|---|---|---|
| `get_scram_credential` d1 p99 | 189 / 189 / 249 us | 269 / 329 / 339 us | +140 us median | missed (10 us) |
| `get_scram_credential` d1 1c p99 | 79 / 79 / 109 us | 93 / 98 / 99 us | +19 us median | missed (10 us) |
| `get_scram_credential` d32 rps | 2545746 / 2592092 / 2939495 | 1210618 / 1234492 / 1241423 | 47.6% of control median | missed (90%) |
| `verify_totp` d1 p99 | 939 / 1099 / 1199 us | 1299 / 1499 / 1499 us | +400 us median | missed (10 us) |
| `verify_totp` d1 1c p99 | 219 / 219 / 229 us | 239 / 239 / 249 us | +20 us median | missed (10 us) |
| `verify` daemon CPU/req | 78.96 / 80.64 / 90.86 ms | 80.54 / 84.03 / 87.72 ms | +3.39 ms median | not measurable |
| `verify` low-Argon2 daemon CPU/req | 72.60 / 74.95 / 84.61 us | 73.79 / 77.17 / 81.53 us | +2.22 us median | not measurable |

`get_scram_credential` at depth 32 costs 1.53 us daemon CPU per request
on control and 3.23 us on new, a 1.70 us increase. The credential open at
100 bytes itself is 1.2 to 1.3 us median in the seal/open table, so on a
CPU-bound 4-worker depth 32 run the 90 percent throughput target would
require less than 0.17 us of added work per request. The depth 1 p99
difference is queueing and tail amplification of the same added worker
time: on one connection the median service difference is +4.53 us daemon
CPU (19.70 to 24.23 us) and p99 +19 us. `verify_totp` similarly adds
2.58 us daemon CPU per request at 4x16 depth 1 and 7.35 us on one
connection; the writer serializes the operation, and its p99 moves
+400 us at 64 connections or +20 us on one connection.

The `verify` target is not measurable on this host with default Argon2id:
the daemon CPU per request spread is about 12 ms for control and 7 ms for
new, while the target is 5 us. A supplementary low-Argon2id configuration
(8 KiB, 1 pass, 1 lane), same for both builds, still has a 7.7 to 12.4 us
spread across runs; its median difference is +2.22 us, inside the 5 us
target, but the noise is larger than the target. The credential open
measured independently at 160 bytes is about 1.0 to 1.3 us p50, below
5 us.

Read allocations and internal errors: cold daemon worker reports in the
measured `get_scram_credential` runs show `read_allocations` 48 to 62,
matching the control's connection buffer-pool allocations (not the
credential path), and `internal=0` in every worker of every run. A
supplementary run warmed the same connection count with write-only
`verify_totp` requests before the measured `get_scram_credential` run;
all three control and three new daemon logs then reported
`read_allocations=0`, `internal=0` and `errors=0`. The server test that
primes one encrypted `get_scram_credential` round and checks the
allocation counter also reports no allocation in the encrypted read path.

### Existing workloads

Medians are min / median / max of three runs, except `has_edge` depth 1
with five runs. All runs ended with `errors=0` and worker `internal=0`.

| workload | depth | control rps | new rps | ratio | control p99 us | new p99 us |
|---|---|---|---|---|---|---|
| `get` | 1 | 552853 / 580476 / 629988 | 574007 / 581358 / 623327 | 1.002 | 199 / 219 / 229 | 199 / 209 / 219 |
| `get` | 32 | 2578323 / 2712799 / 2913593 | 2591580 / 2747134 / 2839562 | 1.013 | 1099 / 1699 / 1799 | 1699 / 1699 / 1799 |
| `email` | 1 | 545215 / 545229 / 549133 | 527842 / 535265 / 608285 | 0.982 | 219 / 259 / 259 | 219 / 229 / 239 |
| `email` | 32 | 1928829 / 2075735 / 2106481 | 1874116 / 2225928 / 2307984 | 1.072 | 1599 / 1899 / 2499 | 1599 / 1599 / 2499 |
| `has_edge` | 1 | 573026 / 617656 / 674580 | 535740 / 608184 / 632143 | 0.985 | 179 / 189 / 219 | 179 / 199 / 249 |
| `has_edge` | 32 | 2254119 / 2606045 / 2774212 | 2455594 / 2616452 / 2886838 | 1.004 | 1199 / 1599 / 1599 | 1399 / 1499 / 1699 |
| `has_path` | 1 | 471009 / 484053 / 501543 | 485618 / 500576 / 504851 | 1.034 | 279 / 309 / 309 | 249 / 269 / 279 |
| `has_path` | 32 | 1405550 / 1515701 / 1548774 | 1428049 / 1553196 / 1606506 | 1.025 | 2099 / 3099 / 3399 | 2599 / 3299 / 3299 |
| `mix` | 1 | 315779 / 316476 / 328136 | 316624 / 319818 / 349304 | 1.011 | 6599 / 6899 / 6899 | 5899 / 6699 / 6799 |
| `mix` | 32 | 337576 / 343779 / 343810 | 331648 / 339410 / 355171 | 0.987 | 22999 / 22999 / 22999 | 21999 / 23999 / 23999 |

Medians within the control run spread or improved; the largest p99
increase is +1000 us on `mix` depth 32 (4.3 percent, below 5 percent) and
the remaining shifts overlap the run ranges. No non-credential workload
shows a throughput or p99 regression beyond the run spread.

## Workload changes under opaque ids

Every benchmark identity is a `service_account` (`svc:` caller-chosen
id): users and bots get generated ids a benchmark cannot name, and real
groups do not accept caller-chosen ids either, so the read preload models
its group entities as service accounts too. Two consequences:

- Numbers measured with this workload are not comparable with the
  baseline and writer-thread tables above (different id space, different
  create path).
- The generated-id create path itself is not benchmarked, because
  `create_delete` uses caller-chosen svc ids whose assigned ids it already
  knows. Benchmarking generated creates means capturing the assigned id
  from each `ok` reply; not implemented.

## TLS listener

ReleaseSafe, fixed code at `888c457` on the branch based on master `dc69d71`
(later commits only update this document), same host as the tables above.
Server `ktls = require`; bench userland TLS 1.3 over loopback, 8 threads x 8
connections (64 connections), preload 10000, fresh database per daemon start.
The daemon runs 4 workers at depth 32 and 2 at depth 1 unless noted;
`crypto_threads = 1`, `max_connections = 4096`. Reads use 5000000 requests at
depth 32 and 2000000 at depth 1; `create_delete` uses 600000 requests. The host
was shared throughout with other CPU-bound work not started by these runs:
the 1-minute load average was 15.1 to 17.1 for the TLS read/write runs, 15.9
to 21.2 for the Unix runs, 16.9 to 17.5 for reads while writes, 16.3 to 19.6
for idle, 17.5 to 20.5 for flood, and 16.6 to 17.6 for the top sample. Raw
load samples sit beside the per-run logs. Healthy runs ended with `errors=0`
except the flood connection errors noted below.

Pins: daemon CPUs 0-11 and bench CPUs 12-19; reads while writes use daemon
CPUs 0-7, write bench 8-11 and read bench 12-19; flood uses daemon CPUs
0-15 (so the default handshake pool is 2 threads) and bench 16-19. Tables
give `min / median / max` of three runs.

### TLS requests

| workload | depth | rps | p99 us | bench CPU us/req | handshake p50 ms |
|---|---|---|---|---|---|
| get | 32 | 1310361 / 1629668 / 1657359 | 9299 / 9799 / 23999 | 1.136 / 1.185 / 1.219 | 36 to 51 |
| get | 1 | 68330 / 75664 / 86163 | 2799 / 3699 / 4699 | 21.939 / 23.118 / 25.446 | 27 to 46 |
| create_delete (writes/s) | 32 | 46858 / 47754 / 49302 | 129999 / 189999 / 219999 | 4.286 / 4.482 / 4.894 | 33 to 96 |

`create_delete` serves 23429 to 24651 measured pairs/s, 46858 to 49302
writes/s. In all TLS runs the handshake error count was zero, `tls_handshakes`
matched the 64 measured connections, and `tls_handshake_ms_max` was 56 to
144 ms.

### Reads while writes run

Daemon 4 workers on CPUs 0-7; a write bench (`create_delete`, 4 threads x 8
connections, depth 32) runs on CPUs 8-11 and starts 1 s before the read bench
(`get`, 8 threads x 8 connections, depth 1, 200,000 reads per run) on CPUs
12-19. The write bench uses 200,000 requests for TLS and 100,000 for Unix so
it outlasts each read run (TLS reads 2.1 to 2.8 s vs writes 8.6 to 9.0 s;
Unix reads 0.58 to 0.71 s vs writes 4.3 to 4.6 s). Each run is a fresh daemon
after preload; host load was 16.9 to 17.5. `writes/s` is the concurrent write
bench's rate.

TLS:

| run | reads/s | read p99 us | writes/s |
|---|---|---|---|
| 1 | 72717 | 12999 | 46272 |
| 2 | 97126 | 1399 | 45153 |
| 3 | 95587 | 1299 | 44472 |

Unix:

| run | reads/s | read p99 us | writes/s |
|---|---|---|---|
| 1 | 297959 | 3299 | 43700 |
| 2 | 280937 | 3699 | 43716 |
| 3 | 345575 | 3199 | 46073 |

The TLS read p99 median is 1,399 us (runs 12,999, 1,399 and 1,299 us); the
Unix control median is 3,299 us (runs 3,299, 3,699 and 3,199 us). Both tables
are concurrent runs with the 4-worker daemon reading while its writer is busy.

### Unix before and after

Same method on master `dc69d71` and fixed branch head, with the Unix socket,
run back to back after the TLS request tables (host load 15.9 to 21.2):

| workload | depth | master rps | branch rps | master p99 us | branch p99 us |
|---|---|---|---|---|---|
| get | 32 | 1009983 / 1312990 / 1361207 | 1214440 / 1515018 / 1777576 | 18999 / 23999 / 33999 | 16999 / 18999 / 18999 |
| get | 1 | 167189 / 222747 / 277475 | 155327 / 273720 / 376238 | 539 / 3899 / 5699 | 369 / 819 / 6099 |
| create_delete (writes/s) | 32 | 39986 / 48491 / 52073 | 49146 / 51202 / 53808 | 139999 / 189999 / 319999 | 119999 / 129999 / 159999 |

No Unix median is lower on the branch: depth 32 +15.4 percent, depth 1 +22.9
percent, `create_delete` +5.6 percent (all spreads overlap heavily on the
loaded host). Branch bench CPU was 0.785 to 0.902 us/req at depth 32, 5.140 to
6.614 at depth 1 and 2.506 to 3.139 for `create_delete`; the base bench did
not report CPU.

### Idle TLS connections

Daemon 4 workers on CPUs 0-11; each run uses a fresh daemon, preload 10000
and a `get` depth 32 bench on CPUs 12-19 with 30,000,000 requests, lasting
16.6 to 23.3 s (at least 10 s). Each run is either plain or `--idle 1000`;
the order alternates plain then idle, idle then plain, plain then idle. Server
RSS is the maximum sampled from `ps` every 0.5 s. Host load was 16.3 to 19.6.

| pair | order | plain rps | idle rps | plain RSS KiB | idle RSS KiB | idle bytes/conn |
|---|---|---|---|---|---|---|
| 1 | plain then idle | 1384558 | 1808982 | 28124 | 56872 | 29438 |
| 2 | idle then plain | 1492411 | 1430828 | 28260 | 64316 | 36921 |
| 3 | plain then idle | 1286419 | 1317668 | 29164 | 56868 | 28369 |

Median 29,438 bytes (28.7 KiB) per idle connection, under the 45 KiB target;
idle connections were not closed (`idle_closed=0`), and median idle throughput
(1,430,828 rps) was 3.3 percent above plain (1,384,558 rps), within the
run-to-run spread: no throughput loss is visible. The idle configuration
raises `handshake_timeout_ms` to 60000 because 1064 concurrent handshakes on
the default one handshake thread for this cpuset exceed the 5 s default under
host load; all 1064 handshakes completed with zero errors.

### Handshake flood

Daemon configuration uses default `handshake_threads` (2 on the 16-CPU
cpuset) and `handshake_timeout_ms = 1000`; a Python helper keeps 2100
non-TLS TCP connections open (2048 handshake queue slots plus 52 excess)
and reconnects closed ones. Each pair is an unflooded then a flooded
`get` depth 1 run of 500000 requests on one daemon:

| pair | unflooded rps | flooded rps | unflooded errors | flooded errors | flood opens | fast / slow closes | max slow ms |
|---|---|---|---|---|---|---|---|
| 1 | 49349 | 73870 | 0 | 0 | 32370 | 22076 / 8194 | 2002 |
| 2 | 60941 | 86687 | 13 | 0 | 10600 | 2580 / 5920 | 2002 |
| 3 | 83416 | 38838 | 0 | 18 | 27080 | 2627 / 22353 | 2031 |

Each pair's daemon log showed `handovers` 128, 115 and 110 (`handover_failures
= 0`; these are the bench's measured connections only), `timeouts` 8192,
5916 and 22246, and `rejected_queue` closes 22130, 2597 and 2658; flood
connections never reached a worker. The 13 unflooded errors in pair 2 and 18
flooded errors in pair 3 were bench connections whose client handshake
finished while the server's lowered 1000 ms deadline expired before
authorization and handover (daemon handshakes 115 and 110 instead of 128;
client `tls_handshake_errors=0`). Pairs 1 and 2 flooded rates exceeded their
unflooded rates; pair 3's flooded rate fell to 38838 from 83416 while 18
connections hit that deadline under load 20.46, so the 10 percent throughput
bound was not resolved on this shared host. Stalled flood connections closed
around the deadline (max observed 2.0 to 2.03 s including scheduling delay).
Pre-authorization failure warnings are limited per handshake thread to 16 per
60-second window; the counters stay exact and suppressed counts are reported
at the next failure window and on thread exit. A short TLS `get` depth 32
check on the final head (500000 requests) had `errors=0`,
`tls_handshake_errors=0` and 64 handshakes; the tables above were not rerun.

### Handshake reload check

Accepting a TLS connection now takes the configuration mutex once to take a reference
and copy the immutable fields. A short handshake-heavy comparison ran on master `62d66a3`
and the reload head `f665712`, both ReleaseSafe, daemon CPUs 0-11 and bench CPUs 12-19:
daemon 4 workers, 4 handshake threads, up to 4096 TLS connections; each of three runs per
side opened 8 threads x 64 connections (512 full mTLS handshakes) and measured 512 `get`
depth 1 requests, with a fresh daemon and preload. Host 1-minute load was 14.9 to 17.8.

| side | wall seconds (3 runs) | handshake p50 ms | handshake p99 ms | handshake max ms |
|---|---|---|---|---|
| master `62d66a3` | 0.694 / 3.411 / 1.295 | 94.0 / 94.0 / 100.0 | 277.0 / 3284.2 / 1116.7 | 277.0 / 3284.2 / 1116.7 |
| reload head `f665712` | 0.536 / 3.631 / 0.844 | 110.0 / 94.0 / 120.0 | 330.0 / 3355.4 / 570.0 | 331.5 / 3355.4 / 575.8 |

All runs completed 512 handshakes with `tls_handshake_errors=0` and `errors=0`. The
wall-time ranges overlap heavily (both sides have one ~3.5 s run under shared host load) and
the handshake percentile spreads overlap, so the single accept-time mutex cost is not
separable from run-to-run host jitter in this short sample. The request tables above were
not rerun.

### Against the section 7 targets

- **get depth 32:** rps target not met in absolute terms: 1,310,361 to
  1,657,359 rps (median 1,629,668) against 2,300,000. Relative to the
  same-host branch Unix median (1,515,018 rps) the TLS median is 107.6
  percent, above the 60 percent design ratio, and TLS p99 median 9,799 us is
  below two times the Unix p99 median 18,999 us. The host was heavily shared
  (load 15.1 to 17.1 for TLS): the Unix control itself reached only 1,312,990
  rps on master and 1,515,018 on the branch, below the 0.2.6 3,821,711 rps
  reference, and the run-to-run spread was large. The earlier branch profile
  (worker CPU 1.65 vs 1.43 us/req TLS vs Unix, bench CPU 1.26 vs 0.64)
  attributed the TLS overhead to per-request userland network/bench work and
  the TLS record path, not a server lock or allocation bottleneck; a fresh
  CPU profile was not taken on this head.
- **get depth 1:** the 188,000 rps and 1 ms target cannot be judged over
  loopback and is not called met. On this host the fixed head measured 68,330
  to 86,163 rps with p99 2,799, 3,699 and 4,699 us. A `top -SH` sample during
  a depth-1 run (85,702 rps, p50 609 us, p99 4,099 us, load 16.6 to 17.6)
  showed the kernel's loopback network thread `swi1: netisr 0` at 80.4 to
  80.6 percent of a CPU and the kernel TLS thread `KTLS thr_0` at 75.3 to
  76.1 percent, while each of the two daemon workers used about 47 to 52
  percent and each bench thread 19 to 24 percent. Loopback and kernel TLS
  processing bound this run, not the daemon workers; measuring this target
  needs a client on a second host.
- **create_delete depth 32:** met: 46,858 to 49,302 writes/s (median 47,754)
  against 24,000.
- **read p99 while writes run:** not consistently met: median TLS read p99
  was 1,399 us against 2,000 us, but the three runs were 1,299, 1,399 and
  12,999 us, with 44,472 to 46,272 writes/s running. The Unix control in the
  same configuration measured 3,199 to 3,699 us p99 (median 3,299 us) with
  43,700 to 46,073 writes/s. Host load was 16.9 to 17.5; the median TLS run
  meets 2 ms, one run exceeds it, and the Unix control did not meet it either
  on this loaded host.
- **idle TLS connections:** met: median 29,438 bytes per idle connection
  against 45 KiB (46080 bytes), runs of 16.6 to 23.3 s, no throughput loss and
  no idle closes.
- **handshake flood:** default 2 handshake threads, queue full, past-capacity
  accepts refused on handshake threads (`rejected_queue` 2.6k to 22k, no
  handover of flood connections), stalled closes at the deadline, warning
  counts bounded per thread and no worker failure. Throughput did not fall
  in pairs 1 and 2 (flooded above unflooded), but pair 3 dropped under load
  while 18 bench connections hit the 1000 ms lowered deadline; the 10 percent
  bound was not consistently demonstrated on this shared host.

## Backup and restore acceptance

These measurements use ReleaseSafe `identityd`, `idctl` and `identityd-bench` from a clean
export of `origin/master` (`a1f9bd8`). The host is the Xeon E5-2620 v4, 20 threads at 2.10 GHz,
128 GiB RAM, FreeBSD 15.1 machine described above and is shared. The daemon used 4 workers,
2 crypto threads, `max_connections = 256`, default `map_size = 64G` and default
`max_write_rate = 512M`; Argon2id and SCRAM used their defaults. The daemon and backup helper ran
on CPUs 0-7, and `identityd-bench` ran on CPUs 12-19 with 4 threads, 16 connections and depth 1.
Databases were preloaded once per size with
`identityd-bench --preload N --passwords P --totp T --requests 1 --workload get`: 100,000
identities with 100 passwords and 200 TOTP credentials; 1,000,000 identities with 1,000
passwords and 2,000 TOTP credentials for backups, get, write tail and phase probes; and a second
1,000,000 identity database with 100,000 passwords and 200,000 TOTP credentials for the
[OPERATIONS.md](OPERATIONS.md#backup-and-restore) restore times and the cancellation and growth runs. The preload daemon used Argon2id 8 KiB and
one iteration with SCRAM 4096. Measured runs used `--preload-mode existing`. All healthy
benchmark runs reported `errors=0` and `err_internal=0`; all backups, checks and restores exited 0.

`$WORK` below is a scratch work directory with `export/` (the clean export), and `work/100k`
and `work/1m` directories holding `run.conf`, `db`, `backups`, `key` and `identityd.sock`. The
measured daemon configuration for each size is:

```ini
[server]
socket = $WORK/work/$SIZE/identityd.sock
workers = 4
crypto_threads = 2
max_connections = 256
[credentials]
key_file = $WORK/work/$SIZE/key
[database]
path = $WORK/work/$SIZE/db
[backup]
directory = $WORK/work/$SIZE/backups
[client.bench]
uid = 1001
backup = true
```

Commands:

```sh
# Start a measured daemon once per size (CPUs 0-7), logging to $WORK/work/$SIZE/run-daemon.log.
cpuset -l 0-7 "$WORK/export/zig-out/sbin/identityd" --config "$WORK/work/$SIZE/run.conf"

# Full backup, five runs per size.
cpuset -l 0-7 "$WORK/export/zig-out/bin/idctl" \
    --socket "$WORK/work/$SIZE/identityd.sock" backup

# Baseline and backup-overlapped benchmark runs, five alternating pairs per workload.
cpuset -l 12-19 "$WORK/export/zig-out/bin/identityd-bench" \
    --socket "$WORK/work/$SIZE/identityd.sock" --preload "$SIZE" --preload-mode existing \
    --requests 500000 --workload get --threads 4 --connections 16 --depth 1
cpuset -l 12-19 "$WORK/export/zig-out/bin/identityd-bench" \
    --socket "$WORK/work/$SIZE/identityd.sock" --preload "$SIZE" --preload-mode existing \
    --requests 5000 --workload create_delete --threads 4 --connections 16 --depth 1
# For each pair, start the backup helper 50 ms before the benchmark:
cpuset -l 0-7 "$WORK/export/zig-out/bin/idctl" \
    --socket "$WORK/work/$SIZE/identityd.sock" backup &
sleep 0.05
cpuset -l 12-19 "$WORK/export/zig-out/bin/identityd-bench" \
    --socket "$WORK/work/$SIZE/identityd.sock" --preload "$SIZE" --preload-mode existing \
    --requests "$REQUESTS" --workload "$WORKLOAD" --threads 4 --connections 16 --depth 1

# Verification and offline replace at 1,000,000 identities, on CPUs 0-7 with the daemon stopped.
"$WORK/export/zig-out/bin/idctl" restore --check \
    --config "$WORK/work/1m/run.conf" --backup "$BACKUP"
"$WORK/export/zig-out/bin/idctl" restore \
    --config "$WORK/work/1m/run.conf" --backup "$BACKUP" --replace
```

For restore phase boundaries only, the second command also ran under external `dtrace` probes
(`proc:::exec-success`, `syscall::fork:entry`, `syscall::fork:return`, `syscall::wait4:return`,
`syscall::fsync:return`, `syscall::renameat:entry` and `proc:::exit` filtered to `idctl`),
without changing or instrumenting the binaries. `idctl` itself ran as the owning user.

For cancellation and growth, the earlier ten-run series (fresh-daemon early-copy series) started
each run from a fresh copy of the compact 734,793,728-byte backup `data.mdb` in a newly created
mode 0700 database directory. Growth configurations used `map_size = 734924800` (128 KiB above
the compact file); no-growth controls used `64G`. `max_write_rate` was `512M` or `1M` as listed.
A daemon ran on CPUs 0-7, the benchmark on CPUs 12-19 with 4 threads, 16 connections, depth 1
and `--requests 2000 --workload create_delete`, and the backup helper used CPUs 0-7. Writes
started 0.4 s after the backup in the backup runs; the copy was cancelled shortly after it
started on the fresh daemon, so few source pages were resident when growth ran. For backup runs
all ten tested either `idctl backup` during the benchmark (growth during copy) or to completion
without growth.

The resident-map series used a compact 640,348,160-byte 1,000,000-identity `data.mdb` and
`map_size = 640413696` (64 KiB above the file) so that both backup and no-backup cases reached
`MapFull` under the same benchmark. Five runs were made for each case: cold without backup,
warm without backup, cold with backup started 50 ms before writes, cold with backup started 1 s
before writes, and warm with backup started 1 s before writes. Warm cases first took one complete
backup to fault the whole map into the daemon (about 641 MB RSS, recorded before each run) and
removed that backup before tracing; cold cases started from a fresh copy. The benchmark used
`--requests 2000 --workload create_delete --threads 4 --connections 16 --depth 1` and
`max_write_rate = 512M`; no-backup cases ran without a backup helper.

Each traced run waited for the `TRACE_READY` marker from external `dtrace` probes on the daemon
before starting the workload, so probe attachment did not pause the daemon during the measured
requests. The probes recorded `backup.Job.cancel` entry, `backup.Manager.releaseCopy` entry and
return, the writer's `kevent` barrier wakes, `mdb_env_set_mapsize` entry, the large `munmap` and
`mmap` syscalls, `lmdb.excludeMapFromCoreDump` entry and return, and the retried commit's first
`pwrite` through its `fdatasync` and metadata `pwrite` return. No binary or source was
instrumented. In the tables, cancel to copy end is `Job.cancel` entry to `releaseCopy` return,
worker barrier is `releaseCopy` return to `mdb_env_set_mapsize` entry, and growth plus retried
commit runs from `releaseCopy` return to the retried metadata `pwrite` return (from
`mdb_env_set_mapsize` entry for no-backup cases, where there is no copy release).

```sh
# Growth during an active copy (map_size = 734924800, rate 512M or 1M):
cpuset -l 0-7 "$WORK/export/zig-out/sbin/identityd" --config "$WORK/work/growth/growth_512.conf"
cpuset -l 0-7 "$WORK/export/zig-out/bin/idctl" --socket "$WORK/work/growth/s" backup &
# wait for the staging .tmp-* directory and 50 ms, then:
cpuset -l 12-19 "$WORK/export/zig-out/bin/identityd-bench" --socket "$WORK/work/growth/s" \
    --preload 1000000 --preload-mode existing --requests 2000 --workload create_delete \
    --threads 4 --connections 16 --depth 1

# Resident-map run (cold case shown; warm cases run one complete idctl backup and remove it
# before attaching probes; map_size = 640413696):
cpuset -l 0-7 "$WORK/export/zig-out/sbin/identityd" --config "$WORK/work/warm/growth.conf"
cpuset -l 0-7 "$WORK/export/zig-out/bin/idctl" --socket "$WORK/work/warm/s" backup &
sleep 1.0
cpuset -l 12-19 "$WORK/export/zig-out/bin/identityd-bench" --socket "$WORK/work/warm/s" \
    --preload 1000000 --preload-mode existing --requests 2000 --workload create_delete \
    --threads 4 --connections 16 --depth 1
```

Host 1-minute load average before each series, with the observed range during the series:

| Series | Before | During |
|---|---|---|
| 100,000 full backups | 5.62 | 5.41 to 5.62 |
| 100,000 `get` | 5.98 | 5.98 to 6.78 |
| 100,000 `create_delete` | 5.50 | 5.50 to 5.78 |
| 1,000,000 full backups | 5.65 | 5.08 to 5.65 |
| 1,000,000 `get` | 5.40 | 5.31 to 5.84 |
| 1,000,000 `create_delete` | 5.17 | 4.70 to 5.22 |
| 1,000,000 check and replace | 5.23 | 5.23 to 7.95 |
| 1,000,000 traced replace | 5.65 | 5.45 to 5.94 |
| 1,000,000 large-preload check and replace | 5.93 | 4.36 to 5.93 |
| 1,000,000 growth during copy, 512M | 5.93 | 5.63 to 5.93 |
| 1,000,000 growth during copy, 1M | 5.82 | 5.62 to 5.91 |
| 1,000,000 growth without backup | 5.62 | 5.49 to 6.33 |
| Writes only | 4.80 | 4.65 to 4.80 |
| Backup without growth | 4.68 | 4.17 to 8.74 |
| 1,000,000 resident-map cold, no backup | 12.17 | 11.99 to 12.17 |
| 1,000,000 resident-map warm, no backup | 11.99 | 11.30 to 14.24 |
| 1,000,000 resident-map cold, backup at 50 ms | 13.51 | 12.83 to 13.51 |
| 1,000,000 resident-map cold, backup at 1 s | 12.83 | 12.04 to 12.83 |
| 1,000,000 resident-map warm, backup at 1 s | 12.50 | 12.50 to 13.15 |

The earlier series started with the 1-minute load below 6. The host was shared and load rose
during the long 100,000 `get`, 1,000,000 check/replace and backup-without-growth series; all ten
runs of the large-preload check/replace series were below 6, the growth-without-backup series
reached 6.33 in later runs, and the backup-without-growth series reached 8.74, with its slowest
write outlier 179.3 ms in run 7 at load 8.24. The five resident-map series ran when the shared
host 1-minute load was 11.30 to 14.24, not below 6; other host jobs kept it between about 6.5 and
14 during the measurement window, so no below-6 window was available for those runs.

### Results against the design targets

| Target | Value | Result |
|---|---|---|
| Backup correctness | CI and smoke pass; healthy runs `errors=0`, `err_internal=0` | pass |
| Blocked-sink cancellation (1M, <=50 ms) | max 1.59 ms at 512M, 0.56 ms at 1M | pass |
| Copy cancellation during growth (1M, <=50 ms; cancel waits at most two 64 KiB `MDB_WBUF` buffer fills) | fresh-daemon early-copy max 1.59 ms at 512M, 0.56 ms at 1M; resident-map max 5.03 ms (cold, backup at 1 s), 2.38 ms (cold, 50 ms), 0.33 ms (warm, 1 s) | pass |
| MapFull growth and retried commit (1M, <=50 ms) | writes crossing configured `map_size`: no growth; fallback path, whole resident map: up to 121.88 ms | crossing pass; fallback missed |
| Shutdown, handoff and state tests | blocked-sink, SIGPIPE and state/cancel tests pass | pass |
| Service availability and replacement | replacement serves with `BackupDisabled`; restart enables backup and cleans `.tmp-*` | pass |
| Full-path backup time: 1M <=6 s, 100k <=1 s with default `max_write_rate = 512M`; output rate <= configured limit; disk backup includes SHA-256, data fsync, manifest and directory fsync | 1M 4.966 to 6.191 s (median 5.539 s), 100k 0.525 to 0.646 s (median 0.582 s) | missed at 1M: pair 3 at 6.191 s >6 s; 100k passes |
| Write tail: 1M 5 alternating `create_delete` runs with backup p99 <=30 ms each, median within 5 ms of paired baseline, throughput >=85% of paired baseline; 100k backup p99 <=60 ms each and throughput >=85% of paired baseline | 1M p99 19.999 to 70.999 ms (median 19.999, change +5.000 ms), median paired throughput 85.74%, 100k p99 15.999 to 40.999 ms (median 18.999), median paired throughput 90.31% | missed at 1M: pair 5 p99 70.999 ms >30 ms; 100k passes |
| Get impact: at 100k and 1M, `get` p99 within 60 us of baseline median and throughput >=85% of baseline | median p99 +20 us both sizes; throughput 96.3% and 99.4% | pass |
| Verification and restore tests: `--check` exits 0 only for full verification, exits 1 for named failures or `CredentialChecksNotRun`, exits 2 for usage; deadline scales with data size and saturates on overflow; all named failure, crash, signal and lock tests pass | CI, smoke and named failure, crash, signal and lock tests pass | pass |
| 1,000,000 identity restore | check 18.47 to 22.45 s, replace 27.36 to 28.44 s; 400,001 credential records verified; 734,793,728-byte file | pass |
| Default config: `512M` default; values parse through `parseSize` in range 1M to 4G; `backup = true` without `uid` rejected at startup | 512M default; parse range and missing-uid validation pass | pass |

Commands and tests:

- Commands: `zig fmt --check build.zig src`; `zig build test --summary all`; `zig build test -Doptimize=ReleaseSafe -Dslow-tests=true --summary all`; `zig build -Doptimize=ReleaseSafe`; `zig build bench -Doptimize=ReleaseSafe`; `sh test/smoke-test.sh`; the backup, bench, growth and restore commands above (growth and cancel timings use the external DTrace probes described in the method).
- Backup correctness tests: `backup service publishes a complete format 1 backup`; `backup service failure seams leave no final backup`; `backup service rejects a page-leak copy without publishing`; `backup cancel while hashing blocks never publishes`; `backup publish refuses an existing final name without overwriting`; `backup of a database after every protocol write operation verifies`; `repeated map growth races short backups`.
- Cancellation and handoff tests: `cancel during copying ends data with EPIPE and never reaches hashing`; `growth cancel during copying cancels the copy and waits only for the copy thread`; `manager close cancels an active copy without waiting for a blocked sink`; `map growth during a real backup cancels the copy and lets the write commit`; `repeated map growth races short backups`; `shutdown cancels an active backup and returns while the sink is blocked`; `shutdown cancels an active copy before the database closes while the sink is blocked`; `SIGTERM during copying, hashing and publishing cancels and cleans up without waiting for the sink`; `installSignalHandlers installs an empty SIGPIPE handler before listener threads`; `empty SIGPIPE handler lets a Unix reply fail to a closed peer`; `copy result handoff predicate requires success and no cancel`; `job transition table allows exactly the design edges`; `cancel in hashing prevents the publish commit`; `backup cancel in publishing still finishes the complete publication`; `backup publish directory fsync failure leaves complete final but reports failed`.
- Service tests: two-daemon `identityd` and `idctl` run; `backup lock contention starts disabled and preserves temp entries`; `backup startup removes only .tmp entries under the lock`; `restore succeeds while a stuck predecessor holds only the backup directory lock`; `daemon guard is opened once, locked once and released after database close before pid cleanup`.
- Backup, pacing and get tests: `backup service publishes a complete format 1 backup`; `pacer tokens refill at the configured rate`; `backup periodic receive sync succeeds and keeps the final sync`; `backup periodic receive sync failure leaves no final backup`; `backup cancel during periodic receive sync leaves no final backup`; `receive sync interval arithmetic at zero, exact multiples and partial blocks`; `backup of a database after every protocol write operation verifies`; `parse backup config and client backup permission`.
- Verification and restore tests: `validation rejects wrong size, wrong digest and short data files`; `validation rejects missing and extra namespaces`; `validation rejects malformed records in every namespace`; `validation rejects damaged credentials of every type and moved credentials`; `validation enforces check records, key ids and key material`; `validation leaves the backup directory and both files unchanged`; `validation rejects swapped leaf pages and a wrong separator key`; `rejects index row with a missing identity owner`; `rejects edge without a reverse edge`; `deadline derives from data size with a floor and saturates on overflow`; `restore refuses missing or wrong key and plaintext backups without touching target`; `restore rejects a staged file whose inode, size or mtime changed after validation`; the restore crash-state, signal, lock-seam, stale-cleanup and read-only-directory tests; `test/smoke-test.sh`.
- Default config tests: `parse backup config and client backup permission`; `validate rejects backup permission without uid`.

### Full backups

Five `idctl backup` runs per size with the daemon on CPUs 0-7 and the helper on CPUs 0-7. Wall
time is around the `idctl` process; the other columns come from the daemon `backup complete` log.
All runs returned the backup path under the configured directory, `source_growth_bytes=0` and
`rate_bytes_per_s=536870912`; the manifest was exactly format 1 with the printed digest.

| Size | `idctl` wall ms min/median/max | daemon duration ms | copy ms | hash + fsync ms | bytes | manifest bytes | SHA-256 |
|---|---|---|---|---|---|---|---|
| 100,000 | 528.453 / 622.226 / 660.736 | 513.300 / 608.562 / 644.771 | 117.772 / 117.959 / 120.859 | 394.021 / 489.652 / 525.515 | 64,147,456 | 125 | `d00089b1525d6fa9f2fdbee6770ca6a0e4e2febfcc2c4fbf89e30bdb80b60ff7` |
| 1,000,000 | 4,141.533 / 4,379.394 / 5,769.176 | 4,126.846 / 4,365.038 / 5,755.116 | 1,205.756 / 1,459.656 / 2,028.840 | 2,893.964 / 2,919.767 / 3,724.547 | 641,294,336 | 126 | `01d19998a6288c7fb7f71a182df89830571565737ed1a488a3700da32ac9002e` |

The pacer starts with a 1 MiB bucket and refills at 536,870,912 bytes/s; the shortest expected copy
times are therefore `(64,147,456 - 1,048,576) / 536,870,912 = 117.6 ms` for 100,000 and
`(641,294,336 - 1,048,576) / 536,870,912 = 1,193 ms` for 1,000,000. Measured copy times were
117.772 to 120.859 ms and 1,205.756 to 2,028.840 ms. The pacing unit test checks token refill
rate and the bucket limit. These isolated runs measured `a1f9bd8`; the five-pair loaded series
below measures baseline `01352b4` (old) and `b79790e` (new).

### `get` impact

Five alternating pairs per size, 500,000 `get` requests each, 4 threads x 16 connections, depth 1.
All runs reported `errors=0` and `err_internal=0`.

| Size | Pair | Baseline p99 us | Backup p99 us | p99 change us | Baseline rps | Backup rps | Throughput ratio |
|---|---|---|---|---|---|---|---|
| 100,000 | 1 | 209 | 219 | +10 | 642,962 | 618,874 | 0.963 |
| 100,000 | 2 | 219 | 229 | +10 | 601,424 | 594,372 | 0.988 |
| 100,000 | 3 | 239 | 269 | +30 | 550,852 | 563,412 | 1.023 |
| 100,000 | 4 | 229 | 269 | +40 | 543,545 | 504,715 | 0.929 |
| 100,000 | 5 | 219 | 239 | +20 | 607,724 | 566,198 | 0.932 |
| 1,000,000 | 1 | 229 | 229 | 0 | 556,619 | 553,300 | 0.994 |
| 1,000,000 | 2 | 249 | 219 | -30 | 511,354 | 576,358 | 1.127 |
| 1,000,000 | 3 | 229 | 249 | +20 | 553,546 | 524,544 | 0.948 |
| 1,000,000 | 4 | 229 | 269 | +40 | 616,951 | 542,474 | 0.879 |
| 1,000,000 | 5 | 239 | 249 | +10 | 520,244 | 537,184 | 1.033 |

Summary min/median/max: 100,000 baseline p99 209/219/239 us, backup p99 219/239/269 us, p99
change +10/+20/+40 us, throughput ratio 0.929/0.963/1.023. 1,000,000 baseline p99
229/229/249 us, backup p99 219/249/269 us, p99 change -30/+10/+40 us, throughput ratio
0.879/0.994/1.127.

### `create_delete` write tail

Five alternating pairs per size, 5,000 requests each, 4 threads x 16 connections, depth 1.
Backup helper on CPUs 0-7 overlapped each benchmark run on CPUs 12-19; each backup completed
before the next pair. All runs reported `errors=0` and `err_internal=0`.

| Size | Pair | Baseline p99 us | Backup p99 us | Baseline writes/s | Backup writes/s | Throughput ratio |
|---|---|---|---|---|---|---|
| 100,000 | 1 | 18,766 | 54,999 | 14,206 | 13,115 | 0.923 |
| 100,000 | 2 | 13,999 | 37,999 | 13,457 | 13,616 | 1.012 |
| 100,000 | 3 | 23,999 | 42,999 | 14,057 | 13,605 | 0.968 |
| 100,000 | 4 | 10,999 | 21,961 | 16,707 | 13,798 | 0.826 |
| 100,000 | 5 | 11,764 | 32,999 | 14,658 | 13,212 | 0.901 |
| 1,000,000 | 1 | 16,999 | 14,608 | 13,677 | 12,222 | 0.894 |
| 1,000,000 | 2 | 16,999 | 25,999 | 12,293 | 11,852 | 0.964 |
| 1,000,000 | 3 | 17,980 | 15,916 | 10,302 | 11,035 | 1.071 |
| 1,000,000 | 4 | 17,999 | 15,999 | 11,291 | 10,772 | 0.954 |
| 1,000,000 | 5 | 15,999 | 17,999 | 11,374 | 11,994 | 1.055 |

Summary min/median/max: 100,000 baseline p99 10,999/13,999/23,999 us, backup p99
21,961/37,999/54,999 us, writes/s ratio 0.826/0.923/1.012; 1,000,000 baseline p99
15,999/16,999/17,999 us, backup p99 14,608/15,999/25,999 us, writes/s ratio
0.894/0.964/1.071. The 1M median backup p99 is 15,999 us against baseline median 16,999 us
(1.0 ms difference), and the maximum backup p99 is 25.999 ms (target 30 ms). At 100k the maximum
backup p99 is 54.999 ms (target 60 ms); one of five 100k pairs had a 0.826 throughput ratio, while
the median 0.923 meets the 85 percent target. The short-run table above measured `a1f9bd8`; the
five-pair comparison below measures baseline `01352b4` (old) and `b79790e` (new).

### Bounded receive sync comparison

The sink fsyncs its staging data file after every 8 MiB received, on the sink thread only; the
default `max_write_rate` remains `512M`. This series measured baseline `01352b4` (old) and
`b79790e` (new) with the same ReleaseSafe daemon, helper and benchmark settings as
the acceptance method above, except that the daemon and backup helper used CPUs 0-11 and the
benchmark used CPUs 12-19. Each run started from a fresh copy of the preloaded database and key,
took one complete warm backup to fault the source map and page cache, removed that backup, and
then ran the measured workload. The warm backup and its `dmu_tx_quota` changes are excluded. The
measured `idctl backup` started 0.05 s after the benchmark began; every benchmark ran longer than
its backup, so writes covered the whole backup. Requests were 15,000 at 100,000 identities and
50,000 at 1,000,000 identities, `create_delete`, 4 threads x 16 connections, depth 1.

There were five pairs per size and code, with pair order alternating across old and new, and each
backup run paired with the adjacent no-backup control of the same code. The host was shared and
loaded; 1-minute load at run start ranged from 10.14 to 19.31. The measured filesystem had about
7.1 GB available. All 40 runs reported `errors=0` and `err_internal=0`. `dmu_tx_quota` is read
from `kstat.zfs.misc.dmu_tx.dmu_tx_quota` after the warm backup and after the measured run;
control rows are no-backup runs. The dirty-data throttle and delay counters did not change in any
run. The slowest single client write is recorded for information; on a shared host it is not a
target (the no-backup controls alone reached 228.755 ms in these runs).

1,000,000 identities:

| Code | Pair | Control p99 ms | Backup p99 ms | p99 change ms | Throughput ratio | Control slowest ms | Backup slowest ms | Backup s | `dmu_tx_quota` control/backup | Load 1m control/backup |
|---|---|---|---|---|---|---|---|---|---|---|
| old | 1 | 14.999 | 23.999 | +9.000 | 0.8125 | 64.882 | 637.206 | 6.216 | 0/2 | 11.61/13.31 |
| old | 2 | 14.999 | 15.999 | +1.000 | 0.8371 | 25.684 | 648.914 | 6.329 | 0/3 | 14.73/17.21 |
| old | 3 | 20.999 | 29.999 | +9.000 | 0.8951 | 63.730 | 596.689 | 5.819 | 0/3 | 12.98/12.47 |
| old | 4 | 12.999 | 15.999 | +3.000 | 0.8600 | 19.437 | 793.737 | 6.409 | 0/5 | 14.31/13.44 |
| old | 5 | 14.999 | 23.999 | +9.000 | 0.7694 | 130.700 | 285.027 | 5.155 | 0/0 | 12.06/10.71 |
| new | 1 | 15.999 | 19.999 | +4.000 | 0.9845 | 218.937 | 77.012 | 5.539 | 0/0 | 13.03/14.01 |
| new | 2 | 12.999 | 19.999 | +7.000 | 0.8513 | 26.833 | 140.037 | 4.966 | 0/2 | 19.31/13.38 |
| new | 3 | 13.999 | 19.999 | +6.000 | 0.8315 | 182.992 | 201.372 | 6.191 | 0/2 | 13.04/13.56 |
| new | 4 | 14.999 | 19.999 | +5.000 | 0.8574 | 167.933 | 160.864 | 5.772 | 0/0 | 11.16/11.83 |
| new | 5 | 22.999 | 70.999 | +48.000 | 0.8616 | 172.165 | 271.548 | 5.442 | 0/2 | 11.78/13.83 |

Summary min / median / max:
- old: control p99 12.999 / 14.999 / 20.999 ms, backup p99 15.999 / 23.999 / 29.999 ms
  (median change +9.000 ms); throughput ratio 0.7694 / 0.8371 / 0.8951; control slowest
  19.437 / 63.730 / 130.700 ms, backup slowest 285.027 / 637.206 / 793.737 ms; full backup
  5.155 / 6.216 / 6.409 s (three runs over 6 s); `dmu_tx_quota` backup total 13, median 3.
- new: control p99 12.999 / 14.999 / 22.999 ms, backup p99 19.999 / 19.999 / 70.999 ms
  (median change +5.000 ms); throughput ratio 0.8315 / 0.8574 / 0.9845; control slowest
  26.833 / 172.165 / 218.937 ms, backup slowest 77.012 / 160.864 / 271.548 ms; full backup
  4.966 / 5.539 / 6.191 s (one run over 6 s); `dmu_tx_quota` backup total 6, median 2.
- The 1M write-tail target is missed by both codes in this series. Old misses median p99 change
  (+9.000 ms >5 ms) and median throughput ratio (83.71% <85%); new misses one run p99
  (70.999 ms >30 ms), while its median p99 change (+5.000 ms) and median throughput ratio
  (85.74%) meet their limits. The 1M full-backup target is missed by both: old three runs over
  6 s, new one run at 6.191 s (other four 4.966 to 5.772 s). Control `dmu_tx_quota` deltas were
  0 in all five pairs of both codes.

100,000 identities:

| Code | Pair | Control p99 ms | Backup p99 ms | p99 change ms | Throughput ratio | Control slowest ms | Backup slowest ms | Backup s | `dmu_tx_quota` control/backup | Load 1m control/backup |
|---|---|---|---|---|---|---|---|---|---|---|
| old | 1 | 13.999 | 23.999 | +10.000 | 0.9403 | 143.979 | 39.133 | 0.636 | 0/0 | 10.36/10.36 |
| old | 2 | 12.999 | 24.999 | +12.000 | 0.8595 | 94.557 | 52.574 | 0.616 | 0/0 | 10.24/10.61 |
| old | 3 | 129.999 | 18.999 | -111.000 | 1.4236 | 228.755 | 46.307 | 0.595 | 0/0 | 10.22/11.01 |
| old | 4 | 15.999 | 14.999 | -1.000 | 0.8224 | 44.294 | 41.832 | 0.680 | 0/0 | 10.16/10.16 |
| old | 5 | 21.999 | 14.999 | -7.000 | 0.9449 | 36.763 | 47.859 | 0.624 | 0/0 | 12.87/12.87 |
| new | 1 | 12.999 | 19.999 | +7.000 | 0.9028 | 24.708 | 173.879 | 0.537 | 0/0 | 10.33/10.14 |
| new | 2 | 15.999 | 40.999 | +25.000 | 0.8487 | 18.614 | 123.804 | 0.582 | 0/0 | 10.61/10.14 |
| new | 3 | 21.999 | 15.999 | -6.000 | 1.0040 | 166.127 | 59.383 | 0.525 | 0/0 | 11.01/10.60 |
| new | 4 | 27.999 | 16.999 | -11.000 | 1.0005 | 173.842 | 18.337 | 0.646 | 0/0 | 10.26/10.72 |
| new | 5 | 20.999 | 18.999 | -2.000 | 0.9031 | 37.710 | 26.911 | 0.598 | 0/0 | 13.04/12.55 |

Summary min / median / max:
- old: control p99 12.999 / 15.999 / 129.999 ms, backup p99 14.999 / 18.999 / 24.999 ms;
  throughput ratio 0.8224 / 0.9403 / 1.4236; control slowest 36.763 / 94.557 / 228.755 ms,
  backup slowest 39.133 / 46.307 / 52.574 ms; full backup 0.595 / 0.624 / 0.680 s;
  `dmu_tx_quota` 0 in every run.
- new: control p99 12.999 / 20.999 / 27.999 ms, backup p99 15.999 / 18.999 / 40.999 ms;
  throughput ratio 0.8487 / 0.9031 / 1.0040; control slowest 18.614 / 37.710 / 173.842 ms,
  backup slowest 18.337 / 59.383 / 173.879 ms; full backup 0.525 / 0.582 / 0.646 s;
  `dmu_tx_quota` 0 in every run.
- The 100k targets pass for both codes: backup p99 at most 40.999 ms (limit 60 ms), median
  paired throughput 90.31% for new (94.03% for old, limit 85%), and full backup at most 0.680 s
  (limit 1 s).

Independent series: six runs per code at 1,000,000 identities, whole map resident, a full backup
during 50,000 `create_delete` writes, alternating old and new order. Old is baseline `01352b4`;
new is the merge of `b79790e` and `0d54259` (8 MiB receive sync and reserved LMDB map). Every run
reported `errors=0`.

| Code | Slowest write ms | Backup time s | Backup p99 ms |
|---|---|---|---|
| old | 261 / 742 / 618 / 432 / 274 / 341 | 4.97 / 6.32 / 6.15 / 6.19 / 4.85 / 5.33 | 17 to 22 |
| new | 103 / 389 / 166 / 171 / 22 / 155 | 5.71 / 4.92 / 5.78 / 6.41 / 4.80 / 5.96 | 19 to 47 |

In this independent series the 1,000,000-identity p99 target (<=30 ms) is missed by one new run
(46.999 ms; old runs were 17 to 22 ms), and the 6 s backup target is missed by three old runs
(6.322, 6.147 and 6.193 s) and one new run (6.410 s).

### Cancellation and growth at 1,000,000 identities

Ten runs were made for each fresh-daemon early-copy series with a fresh copy of the compact
734,793,728-byte backup. Five runs were made for each resident-map case with a fresh copy of the
compact 640,348,160-byte identity-only backup; the warm cases first faulted the whole map with a
complete backup (recorded RSS 641,484 to 641,640 KiB, about 627 MiB) and removed it before the
traced run. Every run reported `errors=0`, `err_internal=0`, one `map grown` event, and (for
active-copy runs) `BackupCanceled` with `source=growth`. The large-preload `restore --check` and
`--replace` series are reported in the next section.

Fresh-daemon early-copy summary min/median/max milliseconds (copy cancelled shortly after it
started on a fresh daemon):

| Series | Cancel to copy end | Worker barrier | `munmap` | `mmap` | Exclude core-dump map | Retried commit | Growth + retried commit | Cancel to retry commit | Slowest client write |
|---|---|---|---|---|---|---|---|---|---|
| Active copy, 512M (fresh, early cancel) | 0.419 / 0.504 / 1.591 | 0.120 / 0.203 / 0.300 | 1.797 / 2.607 / 2.767 | 0.030 / 0.043 / 0.049 | 1.388 / 1.752 / 2.126 | 1.203 / 2.026 / 3.072 | 5.503 / 7.038 / 8.451 | 6.261 / 8.072 / 9.186 | 26.681 / 31.255 / 36.234 |
| Active copy, 1M (fresh, early cancel) | 0.381 / 0.469 / 0.557 | 0.101 / 0.237 / 0.472 | 0.254 / 0.296 / 0.335 | 0.026 / 0.040 / 0.059 | 0.875 / 1.122 / 1.838 | 1.307 / 1.756 / 2.192 | 3.098 / 3.750 / 5.205 | 3.791 / 4.591 / 6.193 | 23.285 / 29.131 / 53.680 |
| Growth without backup (fresh, early cancel) | n/a | 0.108 / 0.209 / 1.602 | 0.109 / 0.150 / 0.183 | 0.018 / 0.025 / 0.034 | 0.745 / 1.138 / 3.610 | 1.668 / 1.937 / 5.206 | 3.296 / 5.045 / 12.241 | n/a | 24.587 / 27.924 / 59.693 |

Resident-map summary min/median/max milliseconds (5 runs per case):

| Series | RSS KiB (median) | Cancel to copy end | Worker barrier | `munmap` | `mmap` | Exclude core-dump map | Retried commit | Growth + retried commit | Slowest client write |
|---|---|---|---|---|---|---|---|---|---|
| Cold, no backup | 14,492 | n/a | n/a | 0.079 / 0.098 / 0.295 | 0.026 / 0.029 / 0.065 | 0.896 / 1.099 / 1.626 | 3.674 / 4.278 / 6.098 | 7.918 / 9.309 / 9.962 | 21.371 / 24.552 / 56.930 |
| Warm, no backup | 641,624 | n/a | n/a | 49.307 / 51.347 / 68.081 | 0.062 / 0.070 / 0.082 | 32.384 / 33.962 / 40.511 | 4.868 / 6.723 / 11.184 | 89.104 / 94.647 / 118.080 | 95.868 / 102.061 / 126.452 |
| Cold, backup at 50 ms | 14,488 | 0.348 / 1.266 / 2.378 | 0.174 / 0.319 / 0.345 | 0.802 / 1.631 / 1.894 | 0.040 / 0.046 / 0.062 | 1.258 / 1.564 / 2.116 | 3.403 / 4.038 / 6.403 | 9.258 / 11.219 / 12.886 | 24.292 / 30.338 / 31.949 |
| Cold, backup at 1 s | 14,480 | 0.341 / 0.504 / 5.031 | 0.197 / 0.251 / 0.421 | 11.356 / 22.686 / 25.851 | 0.055 / 0.062 / 0.067 | 4.856 / 13.701 / 17.449 | 2.191 / 2.576 / 3.031 | 22.633 / 41.192 / 45.811 | 43.007 / 53.537 / 127.648 |
| Warm, backup at 1 s | 641,624 | 0.237 / 0.269 / 0.330 | 0.190 / 0.206 / 0.317 | 41.684 / 55.268 / 58.530 | 0.063 / 0.069 / 0.087 | 28.326 / 35.157 / 57.062 | 4.748 / 5.943 / 11.917 | 76.843 / 102.602 / 121.881 | 83.320 / 110.581 / 130.197 |

Copy cancellation passes as a separate target: fresh-daemon early-copy runs returned `EPIPE` and
ended the copy in at most 1.591 ms at 512M and 0.557 ms at 1M; the resident-map runs took at most
2.378 ms with backup at 50 ms, 5.031 ms with backup at 1 s cold and 0.330 ms with backup at 1 s
warm. Growth plus retried commit passes only for the fresh-daemon early-copy condition (at most
8.451 ms at 512M, 5.205 ms at 1M and 12.241 ms without a backup, including the barrier at most
9.186 ms and 6.193 ms). It misses the 50 ms target when much of the map is resident: cold no
backup took at most 9.962 ms and cold backup at 50 ms at most 12.886 ms, cold backup at 1 s
reached 45.811 ms, and the warm cases reached 118.080 ms without backup and 121.881 ms with
backup at 1 s. The dominant resident-map steps are `munmap` (up to 68.081 ms) and
`excludeMapFromCoreDump` (up to 57.062 ms), both of which grow with resident pages; `mmap` was
at most 0.087 ms and the retried commit at most 11.917 ms. In the cold backup at 1 s case the
run 2 slowest client write was 127.648 ms while growth plus retried commit was 45.811 ms, a
later write tail on the loaded host. The resident-map growth target row above is the fallback
path without an address-space reservation and is recorded as missed; the reserved-map section
below removes `MapFull` at the configured map size and remeasures crossings.

Fresh-daemon early-copy control series min/median/max slowest client write (ms), ten runs each:

| Control | Runs min/median/max ms |
|---|---|
| Writes only (load 4.65 to 4.80) | 21.659 / 25.587 / 64.310 |
| Growth without backup (load 5.49 to 6.33) | 24.587 / 27.924 / 59.693 |
| Backup without growth (load 4.17 to 8.74) | 20.956 / 23.038 / 179.344 (run 7 at load 8.24) |

Fresh-daemon early-copy per-run measurements in milliseconds (cancel to copy end, worker
barrier, `munmap`, `mmap`, exclude map, retried commit, growth plus retried commit, slowest
client write):

| Series | Run | Cancel | Barrier | munmap | mmap | Exclude | Retry commit | Growth + commit | Client max |
|---|---|---|---|---|---|---|---|---|---|
| 512M active | 1 | 0.473 | 0.172 | 2.633 | 0.046 | 2.109 | 3.072 | 8.451 | 36.234 |
| 512M active | 2 | 0.464 | 0.243 | 2.167 | 0.030 | 1.388 | 1.587 | 5.503 | 26.681 |
| 512M active | 3 | 1.011 | 0.233 | 2.361 | 0.038 | 1.758 | 1.786 | 6.815 | 29.487 |
| 512M active | 4 | 0.419 | 0.249 | 2.485 | 0.041 | 2.126 | 2.002 | 7.081 | 31.019 |
| 512M active | 5 | 1.591 | 0.141 | 2.723 | 0.043 | 1.746 | 1.590 | 6.438 | 29.263 |
| 512M active | 6 | 0.758 | 0.129 | 2.680 | 0.045 | 1.778 | 2.049 | 7.012 | 32.846 |
| 512M active | 7 | 0.826 | 0.300 | 2.583 | 0.045 | 1.743 | 2.485 | 7.542 | 33.469 |
| 512M active | 8 | 0.432 | 0.159 | 2.630 | 0.043 | 1.672 | 2.250 | 7.637 | 32.500 |
| 512M active | 9 | 0.531 | 0.256 | 2.767 | 0.041 | 1.785 | 2.102 | 7.065 | 31.491 |
| 512M active | 10 | 0.477 | 0.120 | 1.797 | 0.049 | 1.597 | 1.203 | 6.247 | 27.574 |
| 1M active | 1 | 0.440 | 0.173 | 0.254 | 0.026 | 0.875 | 1.593 | 3.098 | 23.285 |
| 1M active | 2 | 0.381 | 0.172 | 0.289 | 0.038 | 1.030 | 1.783 | 3.657 | 53.680 |
| 1M active | 3 | 0.557 | 0.238 | 0.301 | 0.039 | 1.145 | 2.192 | 4.162 | 30.182 |
| 1M active | 4 | 0.516 | 0.236 | 0.335 | 0.052 | 1.289 | 2.106 | 4.242 | 29.711 |
| 1M active | 5 | 0.438 | 0.312 | 0.286 | 0.040 | 1.099 | 1.937 | 3.782 | 28.395 |
| 1M active | 6 | 0.488 | 0.247 | 0.295 | 0.041 | 0.994 | 1.619 | 3.271 | 32.873 |
| 1M active | 7 | 0.450 | 0.472 | 0.321 | 0.051 | 1.838 | 1.730 | 5.205 | 41.399 |
| 1M active | 8 | 0.495 | 0.215 | 0.273 | 0.037 | 1.045 | 2.067 | 4.172 | 28.551 |
| 1M active | 9 | 0.393 | 0.101 | 0.331 | 0.040 | 1.203 | 1.307 | 3.258 | 26.475 |
| 1M active | 10 | 0.491 | 0.262 | 0.298 | 0.059 | 1.357 | 1.666 | 3.719 | 27.136 |
| Growth only | 1 | n/a | 0.193 | 0.145 | 0.025 | 3.610 | 2.955 | 12.241 | 31.315 |
| Growth only | 2 | n/a | 0.276 | 0.170 | 0.026 | 1.293 | 1.706 | 4.106 | 59.693 |
| Growth only | 3 | n/a | 0.224 | 0.109 | 0.018 | 0.745 | 4.167 | 5.707 | 25.446 |
| Growth only | 4 | n/a | 0.108 | 0.148 | 0.025 | 0.991 | 5.206 | 9.316 | 26.549 |
| Growth only | 5 | n/a | 0.165 | 0.153 | 0.024 | 0.963 | 2.647 | 6.886 | 24.587 |
| Growth only | 6 | n/a | 0.316 | 0.183 | 0.025 | 1.173 | 1.705 | 4.178 | 27.750 |
| Growth only | 7 | n/a | 0.183 | 0.124 | 0.026 | 1.103 | 1.668 | 3.296 | 28.098 |
| Growth only | 8 | n/a | 0.235 | 0.156 | 0.033 | 1.604 | 1.919 | 4.613 | 30.528 |
| Growth only | 9 | n/a | 1.602 | 0.147 | 0.024 | 0.963 | 1.954 | 4.017 | 26.691 |
| Growth only | 10 | n/a | 0.143 | 0.151 | 0.034 | 1.263 | 1.674 | 5.477 | 30.830 |

Resident-map per-run measurements in milliseconds (RSS in KiB, cancel to copy end, worker
barrier, `munmap`, `mmap`, exclude map, retried commit, growth plus retried commit, slowest
client write):

| Series | Run | RSS KiB | Cancel | Barrier | munmap | mmap | Exclude | Retry commit | Growth + commit | Client max |
|---|---|---|---|---|---|---|---|---|---|---|
| Cold, no backup | 1 | 14496 | n/a | n/a | 0.098 | 0.029 | 1.099 | 6.098 | 9.962 | 24.552 |
| Cold, no backup | 2 | 14496 | n/a | n/a | 0.210 | 0.039 | 1.626 | 3.674 | 9.309 | 24.341 |
| Cold, no backup | 3 | 14484 | n/a | n/a | 0.079 | 0.026 | 0.896 | 3.807 | 7.918 | 21.371 |
| Cold, no backup | 4 | 14484 | n/a | n/a | 0.088 | 0.028 | 1.091 | 4.443 | 9.830 | 27.517 |
| Cold, no backup | 5 | 14492 | n/a | n/a | 0.295 | 0.065 | 1.354 | 4.278 | 9.247 | 56.930 |
| Warm, no backup | 1 | 641636 | n/a | n/a | 49.307 | 0.072 | 32.384 | 4.868 | 89.104 | 95.868 |
| Warm, no backup | 2 | 641624 | n/a | n/a | 55.211 | 0.062 | 34.999 | 11.184 | 104.185 | 112.958 |
| Warm, no backup | 3 | 641612 | n/a | n/a | 68.081 | 0.082 | 40.511 | 6.723 | 118.080 | 126.452 |
| Warm, no backup | 4 | 641624 | n/a | n/a | 51.347 | 0.063 | 32.436 | 6.717 | 92.808 | 100.882 |
| Warm, no backup | 5 | 641640 | n/a | n/a | 51.241 | 0.070 | 33.962 | 7.069 | 94.647 | 102.061 |
| Cold, 50 ms | 1 | 14504 | 0.348 | 0.270 | 0.802 | 0.040 | 1.258 | 4.395 | 9.258 | 24.292 |
| Cold, 50 ms | 2 | 14480 | 0.630 | 0.345 | 1.631 | 0.062 | 2.095 | 6.403 | 12.886 | 30.338 |
| Cold, 50 ms | 3 | 14480 | 1.266 | 0.337 | 1.629 | 0.043 | 1.415 | 3.629 | 10.585 | 30.571 |
| Cold, 50 ms | 4 | 14488 | 2.152 | 0.174 | 1.849 | 0.054 | 1.564 | 3.403 | 11.728 | 29.890 |
| Cold, 50 ms | 5 | 14496 | 2.378 | 0.319 | 1.894 | 0.046 | 2.116 | 4.038 | 11.219 | 31.949 |
| Cold, 1 s | 1 | 14496 | 5.031 | 0.251 | 11.356 | 0.063 | 4.856 | 3.031 | 22.633 | 43.007 |
| Cold, 1 s | 2 | 14476 | 0.504 | 0.234 | 25.851 | 0.055 | 14.469 | 2.474 | 45.811 | 127.648 |
| Cold, 1 s | 3 | 14488 | 1.043 | 0.284 | 22.686 | 0.062 | 17.449 | 2.576 | 45.372 | 56.404 |
| Cold, 1 s | 4 | 14472 | 0.493 | 0.197 | 21.942 | 0.059 | 13.701 | 2.941 | 41.192 | 53.537 |
| Cold, 1 s | 5 | 14480 | 0.341 | 0.421 | 23.481 | 0.067 | 11.770 | 2.191 | 40.850 | 51.606 |
| Warm, 1 s | 1 | 641484 | 0.237 | 0.196 | 41.684 | 0.063 | 28.326 | 4.803 | 76.843 | 83.320 |
| Warm, 1 s | 2 | 641628 | 0.269 | 0.330 | 58.149 | 0.069 | 33.153 | 4.748 | 98.824 | 108.362 |
| Warm, 1 s | 3 | 641624 | 0.257 | 0.206 | 49.380 | 0.087 | 57.062 | 11.917 | 121.881 | 130.197 |
| Warm, 1 s | 4 | 641624 | 0.281 | 0.190 | 55.268 | 0.064 | 36.927 | 7.979 | 102.602 | 112.879 |
| Warm, 1 s | 5 | 641628 | 0.317 | 0.248 | 58.530 | 0.074 | 35.157 | 5.943 | 102.776 | 110.581 |

### Reserved map (address-space reservation)

`LmdbBackend.open` opens a read-write environment with an address-space map of
`map_size * 256` capped at 16 TiB on 64-bit (1 GiB on 32-bit; a configured size at or above the
cap uses the configured size), leaving `map_size` as the logical configured size. The file stays
sparse and grows with the data. If the platform refuses the reservation (for example under a
lower `RLIMIT_AS`) the open falls back to the configured map size with a warning; the existing
`growMap` path remains for a refused or exhausted reservation.

Measurements used ReleaseSafe `identityd` and `identityd-bench` from commit `0d54259` with the
1,000,000-identity preload (`data.mdb` 641,339,392 bytes). Crossing runs used
`map_size = 641400000` (60,608 bytes above the file; reserved map 164,198,400,000 bytes);
non-crossing controls used `map_size = 64G` (reserved map 16 TiB). Each run copied the database
and key, took one complete warm backup to fault the whole map into the daemon (recorded RSS
642,448 to 642,476 KiB) and removed that backup. The daemon and backup helper ran on CPUs 0-11;
the benchmark ran on CPUs 12-19 with 4 threads, 16 connections and depth 1. Every crossing run's
file grew from 641,339,392 to 641,437,696 to 641,445,888 bytes (over the configured size), and no
daemon logged `map size grown` or `MapFull`. Host 1-minute load was 7.24 to 12.36 for the write
pairs and 6.04 to 11.95 for the get pairs.

Write crossing latency, ten pairs in two five-pair batches with alternating order, `create_delete`, 5,000 requests:

| Case | p50 ms min/median/max | p99 ms min/median/max | Slowest ms min/median/max | Writes/s min/median/max |
|---|---|---|---|---|
| Crossing `map_size` | 8.699 / 9.299 / 9.799 | 14.788 / 28.999 / 159.295 | 14.788 / 29.790 / 159.295 | 11,059 / 12,996 / 13,523 |
| Non-crossing `64G` | 9.499 / 9.649 / 10.999 | 15.513 / 19.999 / 129.999 | 15.513 / 21.671 / 153.215 | 10,785 / 12,619 / 13,195 |

Median request latency was lower and throughput higher in the crossing runs; both groups had
host transaction-group stalls in p99 and slowest writes, so the tails do not separate the cases,
and no crossing reached `MapFull`, `growMap` or a barrier. Five alternating `get` pairs, 500,000
requests each, measured control p99 209 / 239 / 389 us (min/median/max) and crossing p99
259 / 279 / 389 us, with get throughput median 566,950 versus 564,428 rps; paired throughput
ratios were 0.918 / 1.158 / 1.018 / 0.851 / 1.016 (median 1.016). Each crossing get run
followed a 5,000-request write run that grew the file over the configured size and logged no
`map size grown`. Crossing get request maxima were 2,218 to 11,347 us versus 6,282 to 58,440 us
for the controls.

Independent crossing series: six runs per code at 1,000,000 identities with the whole map
resident, 5,000 `create_delete` writes past the configured map size while `get` requests ran.
Old is baseline `01352b4`; new is the merge of `b79790e` and `0d54259`. Every run reported
`errors=0`.

| Code | Slowest write ms | Map growths | Slowest read ms |
|---|---|---|---|
| old | 94 / 134 / 141 / 125 / 118 / 98 | one each run | 81 to 211 |
| new | 11 / 10 / 15 / 12 / 14 / 112 | none | 8 to 196 |

The reserved-map code had no map growth and lower write latency except one host stall; the
slowest read is noisy in both codes and shows no difference.

Backup, restart, smaller configured map size and fallback:

- Backup during crossing, three runs: `idctl backup` started first and a 5,000-request write
  crossed the boundary during the copy. All three backups exited 0 and passed `restore --check`,
  with no cancel and no growth log, source growth 18,944,000 to 19,869,696 bytes, duration
  5,639.601 to 5,987.541 ms, and file sizes 660,283,392 to 661,209,088 bytes after writes.
- Restart after crossing, three runs: crossed files of 641,437,696 to 641,445,888 bytes reopened
  at the same size, served `get` and `create_delete` with `errors=0`, logged no map growth, and
  left the file at 641,437,696 to 641,445,888 bytes.
- Smaller configured `map_size`: a crossed 641,445,888-byte database opened with
  `map_size = 512M` (reserved map 137,438,953,472 bytes; daemon VSZ 134,248,092 KiB, RSS
  14,724 KiB), served get and write, backed up with stored map size 137,438,953,472 bytes and
  passed `restore --check`; the file size stayed 641,445,888 bytes.
- Fallback under `RLIMIT_AS`: with `ulimit -v` 1 TiB and `map_size = 64G`, the 16 TiB
  reservation was refused; the daemon logged `LMDB reserved map size 17592186044416 bytes is
  unavailable; using configured map size 68719476736 bytes`, mapped 64 GiB (VSZ 67,139,228 KiB),
  backed up with stored map size 64 GiB in both meta pages, passed `restore --check` and served
  get. With a 1 GiB limit both reservation and configured map failed; the daemon exited 1 after
  logging the reservation refusal and `opening database ... failed: NOMEM` and created no socket.

Unpatched LMDB 0.9.31 checks (raw C probe and tools against a copy of the 100,000-identity and
1,000,000-identity preloads):

- Address space and data file at open: mapping sizes 64 GiB and 16 TiB both left the data file
  unchanged (64,352,256 and 641,339,392 bytes); `me_mapaddr` was `0x0` in both because
  `MDB_FIXEDMAP` is not set. Five daemon opens of the 1,000,000-identity copy left the file at
  641,339,392 bytes; RSS was 14,444 / 14,456 KiB median (old 64 GiB / new 16 TiB map; ranges
  14,436 to 14,560 and 14,452 to 14,552 KiB), VSZ 67,139,228 versus 17,179,899,548 KiB, and
  host-wide `vm.pmap.user_pt_page_count` deltas were 96 / 99 pages median (old ranges 93 to 103,
  new 96 to 108), so the larger mapping added no measurable page-table or RSS cost at open.
- Resident 1,000,000-identity map (all 1,015,626 identity entries read; RSS 477,432 to 554,616
  KiB): 64 GiB mapping open 0.391 / 0.394 / 1.782 ms (min/median/max), close 37.333 / 42.813 /
  59.526 ms; 16 TiB mapping open 0.350 / 0.377 / 0.954 ms, close 38.228 / 43.529 / 63.811 ms;
  data file size stayed 641,339,392 bytes in every run.
- Persisted `mm_mapsize`: a same-value write on the 100,000-identity copy with the 16 TiB mapping
  left file size at 64,352,256 bytes and stored 17,592,186,044,416 bytes in the newer meta page.
  Standard `mdb_stat -e`, `mdb_dump -s identities` and `mdb_copy` succeeded with that map size.
  A daemon backup from the reserved configuration carries the reserved map size in both meta
  pages; `restore --check` and `restore` treat the configured size or its reservation as
  matching. The daemon's 641,400,000-byte configuration accepted 164,198,400,000 bytes without a
  warning; restoring the same backup with `map_size = 64G` or `1G` succeeded with a map-size
  warning and retained 164,198,400,000 bytes in both target meta pages.
- Core-dump exclusion at open: external DTrace on two daemon opens recorded
  `lmdb.excludeMapFromCoreDump` 0.737 and 0.789 ms total. The map's `MADV_NOCORE` `madvise` had
  length 164,198,400,000 bytes (the reserved map) and took 5.1 and 7.2 us; the key ring's
  4,096-byte `MADV_NOCORE` call took 2.3 and 4.6 us. The scan and `madvise` run once at open
  because a configured crossing does not remap; `mdb_env_info` does not expose the map address
  without `MDB_FIXEDMAP` (`me_mapaddr=0x0`), so the existing `kern.proc.vmmap`
  inode/filesystem match remains.

### Verification and restore at 1,000,000 identities

Times rise on a loaded host: at load average 8 to 10, full 1,000,000-identity backups took 6.2,
6.7 and 8.1 s, above the 6 s target, and check and restore times also increase with host load.

Two preloads are reported. The larger database, used for the OPERATIONS.md times, was preloaded with
1,000,000 identities and `--passwords 100000 --totp 200000`. Its `data.mdb` is 734,793,728 bytes
with SHA-256 `dc4ca93befe5f750845d085a07541f663be866d09b0bb14e455feb3cb65d7254` and manifest
126 bytes. Every check and restore reported `identities=1015626 identity_idx=3031252 groups=0
group_idx=0 edges=1015625 edges_rev=1015625 credentials=400001`, with `credentials: 400000 user
records, 1 check records`, key id `5ca040fb`, and map size 68,719,476,736 bytes matching
configured and mapped. Three isolated checks and three untraced replaces ran with the daemon
stopped on CPUs 0-7; the series started at load 5.93, with check runs at 5.93, 5.32 and 5.55 and
replace runs at 5.20, 5.02 and 4.36; the preserved old file was removed between replace runs.
The target old `data.mdb` and backup `data.mdb` were each 734,793,728 bytes.

| Operation | Runs wall ms min/median/max | Result |
|---|---|---|
| `idctl restore --check` | 18,468.049 / 19,087.673 / 22,453.114 | exit 0, `verified: yes` on all three |
| `idctl restore --replace` | 27,359.361 / 28,335.360 / 28,438.848 | exit 0, restored and verified on all three |

The earlier 641,294,336-byte table below uses only 1,000 password identities and 2,000 TOTP
identities (4,000 user credential records and one check record, compared with 400,000 user
credential records and one check record in the larger database). It is kept to show the difference
in validation time; its phases were also measured separately.

The smaller 1M backup was created from the database preloaded with 1,000,000 identities, 1,000
passwords and 2,000 TOTP credentials, using default measured-daemon settings. Its `data.mdb` is
641,294,336 bytes with SHA-256
`01d19998a6288c7fb7f71a182df89830571565737ed1a488a3700da32ac9002e` and manifest 126 bytes.
The preloaded live database was 641,339,392 bytes before the `create_delete` benchmark runs
grew it to 663,158,784 bytes; repeated replace runs then replaced the 641,294,336-byte restored
database. Three isolated `idctl restore --check` runs and three untraced `idctl restore --replace`
runs were run with the daemon stopped on CPUs 0-7 (load 5.23 before the series, with load described
above); the preserved old file was removed between replace runs.

| Operation | Runs wall ms min/median/max | Result |
|---|---|---|
| `idctl restore --check` | 15,733.000 / 17,439.729 / 18,631.466 | exit 0, `verified: yes` on all three |
| `idctl restore --replace` | 22,569.214 / 22,994.425 / 23,147.254 | exit 0, restored and verified on all three |

Every check and restore reported the same records: `identities=1015626 identity_idx=3031252
groups=0 group_idx=0 edges=1015625 edges_rev=1015625 credentials=4001`, with `credentials: 4000
user records, 1 check records`, key id `ce8b84b0`, and map size 68,719,476,736 bytes matching
configured and mapped. The check and restore outputs contained only success lines and the two
section 9 rollback warnings; standard error was empty on every run.

Space in the smaller 641 MB restore runs:

| Item | Bytes |
|---|---|
| Preloaded live `data.mdb` before benchmark writes | 641,339,392 |
| Backup `data.mdb` (compacted snapshot) | 641,294,336 |
| Staging copy `.restore-*/data.mdb` final size (all three traced runs) | 641,294,336 |
| Old `data.mdb` in repeated replace runs | 641,294,336 |
| Old `data.mdb` on the first replace run after benchmark writes | 663,158,784 |

The old `data.mdb` is preserved with a hard link, so it does not consume a second copy of its
blocks until the preserved file is removed. Restore needs free space in the target filesystem for
the staging copy, which equals the backup `data.mdb` size (641,294,336 bytes for this database);
the backup file itself also occupies 641,294,336 bytes and remains on disk.

Phase boundaries measured around three real `idctl restore --replace` runs on the smaller
641,294,336-byte database with external DTrace probes on the merged binary (no source
instrumentation; the probes add some overhead, so the probed totals are 0.7 to 1.1 s above the
untraced wall times above):

| Run | Target setup, staging copy/hash and data fsync ms | Parent staging layout and re-hash ms | Validation child ms | Commit and cleanup ms | Probed total ms |
|---|---|---|---|---|---|
| 1 | 4,371.238 | 4,029.717 | 15,696.544 | 4.639 | 24,102.138 |
| 2 | 4,615.166 | 3,513.686 | 15,115.887 | 3.828 | 23,248.567 |
| 3 | 4,708.800 | 3,893.737 | 15,420.629 | 2.723 | 24,025.889 |
| min/median/max | 4,371.238 / 4,615.166 / 4,708.800 | 3,513.686 / 3,893.737 / 4,029.717 | 15,115.887 / 15,420.629 / 15,696.544 | 2.723 / 3.828 / 4.639 | 23,248.567 / 24,025.889 / 24,102.138 |

The first phase covers target, guard, lock and source open, staging creation, copying and SHA-256
of the backup data, and the staged data fsync. The parent phase is `validateStagingDirectory`
layout and manifest checks and its second SHA-256 pass over the staged data before `fork`. The
child phase is the validation child's LMDB open, page and metadata checks, namespace and record
scans, index/edge reference checks, key checks and all 4,000 credential decryptions and record
checks. Commit and cleanup covers the preserved hard link and directory fsync, staged stat
recheck, atomic rename and directory fsync, old `lock.mdb` removal and directory fsync, staging
removal and the output report.

### Restore check SHA-256 timing (OpenSSL vs std SHA-256)

Measured on FreeBSD 15.1-RELEASE-p2 with Intel(R) Xeon(R) CPU E5-2620 v4 @ 2.10GHz using real
ReleaseSafe binaries (`zig build -Doptimize=ReleaseSafe -j4`). Source versions compared:
`origin/master` `3abf17205e56c63c1b6dfedd5a828b3b2b3fe8f7`, PR commit
`2350c11578ad7c2c1bda6ef37d1527acc99e62a1` with `std.crypto` SHA-256 in `hashData`, and branch
commit `1afa1a4060511de78670513de36ce9f50707d4f1` restoring OpenSSL `hashData` plus a raw `mmap`
address-space preflight before hashing.

Data: `identityd-bench --preload 1000000 --requests 1000 --workload get` against a daemon built
from master, then `idctl backup` produced a backup whose `data.mdb` is `903,950,336` bytes. All
versions ran `idctl restore --check --config <same config> --backup <same backup>` on that one
backup in three Latin-square ordered rounds: round 1 master, pre-OpenSSL PR, OpenSSL branch;
round 2 pre-OpenSSL PR, OpenSSL branch, master; round 3 OpenSSL branch, master, pre-OpenSSL PR.
Each command ran sequentially with the daemon stopped. Every one of the 9 runs exited 0 with
`verified: yes`. Host 1-minute load average during runs ranged from 9.11 to 18.43 (shared host;
balanced across positions by the Latin square).

Run 1, Run 2 and Run 3 below list each binary's three runs in its own execution order within the
rounds above.

| Binary (`idctl`) | Run 1 s | Run 2 s | Run 3 s | Median s (min to max) | Median / master median |
|---|---|---|---|---|---|
| Master `3abf172` | 23.398 | 23.304 | 22.502 | 23.304 (22.502 to 23.398) | 1.000 |
| Pre-fix PR `2350c11` (`std` SHA-256) | 75.183 | 74.456 | 78.547 | 75.183 (74.456 to 78.547) | 3.226 |
| OpenSSL + preflight `1afa1a4` | 22.256 | 22.537 | 21.928 | 22.256 (21.928 to 22.537) | 0.955 |

Restoring OpenSSL hashing brings `restore --check` back within 5% of master (median ratio 0.955).

## Audit write path acceptance

ReleaseSafe prototype against control `master` at `b4586770725c29c471c8bec12e7c5666644f05ec`:
paired write throughput target is at least 85 percent of control at depth 1 and depth 8 for
`add_edge_new`, `create_delete` (two records per pair) and `set_password`, plus depth-1 `get`
p99 at most 60 us above control. `create_delete` and `add_edge_new` were measured at commit
`28c09b9d60050f83e7bd3191730ee9fd62e1ff2e`; `set_password` and depth-1 `get` were measured at
`c194a4f47b6f52ab1555bb09f9bceda5649dfe1d` and were not repeated.
Daemon used 4 workers, 2 crypto threads, `max_connections = 256`, default Argon2id, SCRAM and
`map_size`, pinned to CPUs 0-11; `identityd-bench` used 4 threads, 16 connections and depth 1 or
8 on CPUs 12-19. Each run used a fresh copy of one 1,000,000-identity pre-audit seed database
(336,019,456-byte `data.mdb`; identities and indexes, check record, no audit namespaces) and
ran for at least 5 seconds with `errors=0`; the shortest `28c09b9` run was 14.954 seconds and
the shortest retained `c194a4f` run was 9.458 seconds.
Prototype startup upgraded each copy in place before the measured run. Pair order alternated
control/prototype and prototype/control across five pairs, with each pair started after the
quiet-window check. Requests per run: `add_edge_new` 150,000 at depth 1 and 500,000 at depth 8;
`create_delete` 150,000 at depth 1 and 400,000 at depth 8; `set_password` 400; `get` 6,000,000.

Write pairs (add_edge_new and set_password: requests/s; create_delete: writes/s; prototype
avg/max are writer operations per commit and maximum group size from the prototype log):

| Workload | Depth | Pair | Control | Prototype | Ratio | Seconds c/p | Proto avg/max |
|---|---|---|---|---|---|---|---|
| add_edge_new | 1 | 1 | 8292 | 10031 | 121.0% | 18.090 / 14.954 | 47.66 / 64 |
| add_edge_new | 1 | 2 | 7740 | 7188 | 92.9% | 19.379 / 20.867 | 32.20 / 64 |
| add_edge_new | 1 | 3 | 7902 | 7523 | 95.2% | 18.982 / 19.940 | 32.04 / 58 |
| add_edge_new | 1 | 4 | 8209 | 7493 | 91.3% | 18.273 / 20.019 | 32.06 / 58 |
| add_edge_new | 1 | 5 | 7981 | 7484 | 93.8% | 18.794 / 20.042 | 32.13 / 64 |
| add_edge_new | 8 | 1 | 30933 | 26745 | 86.5% | 16.164 / 18.695 | 256.28 / 512 |
| add_edge_new | 8 | 2 | 31853 | 27211 | 85.4% | 15.697 / 18.375 | 256.02 / 504 |
| add_edge_new | 8 | 3 | 32216 | 26865 | 83.4% | 15.520 / 18.612 | 256.81 / 510 |
| add_edge_new | 8 | 4 | 30917 | 27055 | 87.5% | 16.172 / 18.481 | 255.89 / 498 |
| add_edge_new | 8 | 5 | 30442 | 25568 | 84.0% | 16.425 / 19.556 | 256.02 / 505 |
| create_delete | 1 | 1 | 14359 | 11890 | 82.8% | 20.893 / 25.230 | 32.07 / 59 |
| create_delete | 1 | 2 | 14232 | 12137 | 85.3% | 21.079 / 24.717 | 32.13 / 64 |
| create_delete | 1 | 3 | 13465 | 12789 | 95.0% | 22.279 / 23.458 | 33.25 / 64 |
| create_delete | 1 | 4 | 14378 | 11733 | 81.6% | 20.866 / 25.569 | 32.12 / 64 |
| create_delete | 1 | 5 | 14358 | 12154 | 84.6% | 20.894 / 24.684 | 32.15 / 64 |
| create_delete | 8 | 1 | 34291 | 28601 | 83.4% | 23.330 / 27.971 | 259.74 / 512 |
| create_delete | 8 | 2 | 34079 | 28132 | 82.5% | 23.475 / 28.437 | 255.84 / 502 |
| create_delete | 8 | 3 | 34841 | 29494 | 84.7% | 22.961 / 27.124 | 259.40 / 511 |
| create_delete | 8 | 4 | 35526 | 28893 | 81.3% | 22.519 / 27.688 | 256.16 / 507 |
| create_delete | 8 | 5 | 33942 | 27410 | 80.8% | 23.569 / 29.187 | 256.41 / 509 |
| set_password | 1 | 1 | 22 | 21 | 95.5% | 18.547 / 19.226 | 1.00 / 1 |
| set_password | 1 | 2 | 19 | 21 | 110.5% | 20.632 / 18.728 | 1.00 / 1 |
| set_password | 1 | 3 | 20 | 21 | 105.0% | 20.043 / 18.728 | 1.00 / 1 |
| set_password | 1 | 4 | 22 | 21 | 95.5% | 18.520 / 19.437 | 1.00 / 2 |
| set_password | 1 | 5 | 21 | 22 | 104.8% | 19.118 / 18.577 | 1.00 / 1 |
| set_password | 8 | 1 | 21 | 21 | 100.0% | 18.783 / 19.493 | 1.00 / 1 |
| set_password | 8 | 2 | 21 | 22 | 104.8% | 19.368 / 18.442 | 1.00 / 1 |
| set_password | 8 | 3 | 21 | 21 | 100.0% | 18.781 / 19.378 | 1.00 / 1 |
| set_password | 8 | 4 | 20 | 21 | 105.0% | 19.587 / 19.015 | 1.00 / 1 |
| set_password | 8 | 5 | 21 | 20 | 95.2% | 19.128 / 19.605 | 1.00 / 1 |

Summary (median paired ratio, range; prototype median avg operations per commit (range), max
group size):

| Workload | Depth | Median ratio | Range | Avg ops/commit | Max group |
|---|---|---|---|---|---|
| add_edge_new | 1 | 93.8% | 91.3 to 121.0% | 32.13 (32.04 to 47.66) | 64 |
| add_edge_new | 8 | 85.4% | 83.4 to 87.5% | 256.02 (255.89 to 256.81) | 512 |
| create_delete | 1 | 84.6% | 81.6 to 95.0% | 32.13 (32.07 to 33.25) | 64 |
| create_delete | 8 | 82.5% | 80.8 to 84.7% | 256.41 (255.84 to 259.74) | 512 |
| set_password | 1 | 104.8% | 95.5 to 110.5% | 1.00 (1.00 to 1.00) | 2 |
| set_password | 8 | 100.0% | 95.2 to 105.0% | 1.00 (1.00 to 1.00) | 1 |

Depth-1 `get` p99 pairs (6,000,000 requests per run, all errors 0):

| Pair | Control p99 us | Prototype p99 us | Delta us | Seconds c/p |
|---|---|---|---|---|
| 1 | 239 | 229 | -10 | 10.032 / 9.601 |
| 2 | 279 | 239 | -40 | 12.134 / 9.850 |
| 3 | 229 | 239 | +10 | 9.519 / 10.005 |
| 4 | 229 | 249 | +20 | 10.068 / 9.879 |
| 5 | 229 | 219 | -10 | 9.458 / 9.665 |

The `set_password` pair rows and depth-1 `get` table are the `c194a4f` measurements; the
`add_edge_new` and `create_delete` rows are from `28c09b9`.

Target status: the 85 percent write target is met by median paired ratio for `add_edge_new`
depth 1 (93.8%) and depth 8 (85.4%), and `set_password` depth 1 (104.8%) and depth 8 (100.0%).
`create_delete` still misses the 85 percent target at depth 1 (84.6%) and depth 8 (82.5%);
targets were not changed. Depth-1 `get` p99 meets the 60 us target with a median paired delta
of -10 us (range -40 to +20 us).

Profile for the missed `create_delete` target (DTrace `profile-997`, 5-second runs of both
binaries at depth 1 and depth 8; sample counts are per-process user stacks; audit build union
is the unique stacks naming `buildRecord`, `DeleteBuilder.flushPart`, `audit_store.decodeRecord`,
`audit_store.encodeRecord`, `decodedBloomPositions` or `appendPendingPart`):

- Depth 8, prototype: 4,546 samples, writer 4,018 (88.4%), worker 455 (10.0%). `mdb_txn_commit`
  stacks are 716 (15.8%), including `pwrite` 202, `_fdatasync` 138 and `_writev` 71 (411, 9.0%
  of all samples). Audit build union is 315 (6.9%): `buildRecord` 183 (4.0%), `flushPart` 129
  (2.8%), `decodeRecord` 116 (2.6%), `encodeRecord` 62 (1.4%), `decodedBloomPositions` 18
  (0.4%), `appendPendingPart` 10 (0.2%); writer `mdb_put` outside `apply` is 84 (1.8%).
- Depth 8, control: 4,609 samples, writer 4,039 (87.6%), worker 523 (11.3%). `mdb_txn_commit`
  stacks are 783 (17.0%), including `pwrite` 201, `_fdatasync` 132 and `_writev` 75 (408, 8.9%
  of all samples).
- Depth 1, prototype: 3,995 samples, writer 2,766 (69.2%), worker 1,112 (27.8%).
  `mdb_txn_commit` stacks are 1,023 (25.6%), including `pwrite` 449, `_fdatasync` 268 and
  `_writev` 130 (847, 21.2% of all samples). Audit build union is 154 (3.9%): `buildRecord` 92
  (2.3%), `flushPart` 62 (1.6%), `decodeRecord` 56 (1.4%), `encodeRecord` 33 (0.8%),
  `decodedBloomPositions` 11 (0.3%), `appendPendingPart` 6 (0.2%); writer `mdb_put` outside
  `apply` is 68 (1.7%).
- Depth 1, control: 3,905 samples, writer 2,543 (65.1%), worker 1,258 (32.2%).
  `mdb_txn_commit` stacks are 1,015 (26.0%), including `pwrite` 522, `_fdatasync` 267 and
  `_writev` 32 (821, 21.0% of all samples).

The reservation effect is gone: prototype `create_delete` groups average 32.13 operations
(maximum 64) at depth 1 and 256.41 (maximum 512) at depth 8, and the three write syscalls now
have the same profile share as control (21.2% versus 21.0% at depth 1; 9.0% versus 8.9% at
depth 8). Both runs are writer-bound (depth 8: prototype 88.4%, control 87.6%; depth 1:
prototype 69.2%, control 65.1%). The remaining shortfall is writer work that the audit path
adds: record encoding and decode validation, Bloom position extraction and delete part flush
account for 6.9% of all samples at depth 8 and 3.9% at depth 1 (union of those stacks), with
the parent append adding `mdb_put` outside `apply` (1.8% and 1.7%) and its page work. No
further tuning was done and the target was not changed.

Functional fault injection and tests verify the pending 16 MiB byte cap closes a group before
overflow using real delete record bytes and loses no record, a successful recorded child
retains only its built parts, two closed-block keys and actual pending bytes while a failed or
no-record child releases everything, edge-less deletes commit in one group at default limits,
multi-part deletes retain only the parts and bytes they used, `MapFull` during the parent
append and commit restores `next_seq` and the open-block filter snapshot and retries without
duplicate records, `TxnFull` during append fails the whole group with `Storage`, closed-block
filters and block states are written and validated with the boundary record, an unrecordable
middle operation fails alone while its siblings commit with consecutive sequences, and the
backup validator rejects unexplained audit sequence gaps.

## Audit read path acceptance

Setup: ReleaseSafe build of code commit `4e37703` against control `1029479` (master after
step 1) on a warm-cached 10,000,000-record audit log (2,441 closed-block Bloom filters, 1M
preloaded identities), 4 server workers on CPUs 0-5, get bench on CPUs 6-11, query driver on
CPUs 12-19. `get` load is 4 threads, 16 connections, depth 1. Export and overload runs use
8,000,000 get requests per run (9.43 to 12.02 s on clean runs); baseline and sparse runs used
4,000,000 get requests per run and their page code is unchanged in `4e37703`, so their
five-pair results carry over. Load below 8 and no `xz` were checked before each measured run;
`errors=0` on every run and every driver; per-page item counts never exceeded 16. Five
alternating pairs are shown for baseline, export and sparse, three for overload; every pair
is listed and disturbed pairs are marked in their row.

Target: paired get p99 delta at most 60 us for baseline, one exporter at 16 records per page
scanning at least 1.92M records per run, and one sparse filtered scan with the 16-filter-probe
limit.

### Baseline (5 pairs)

| Pair | Control p99 us | Prototype p99 us | Paired delta us | Control rps | Prototype rps | Throughput change | Note |
|---|---:|---:|---:|---:|---:|---:|---|
| 1 | 189 | 199 | +10 | 764,081 | 781,501 | +2.3% | |
| 2 | 179 | 179 | 0 | 736,615 | 882,512 | +19.8% | |
| 3 | 169 | 149 | -20 | 817,314 | 922,855 | +12.9% | |
| 4 | 179 | 179 | 0 | 811,253 | 822,223 | +1.4% | |
| 5 | 179 | 179 | 0 | 810,249 | 801,657 | -1.1% | |

Baseline page code is unchanged in the measured build and median paired delta is 0 us (range
-20 to +10 us), passing the 60 us target on all five pairs.

### One exporter at 16 records per page (5 pairs)

Exactly one exporter connection (`kind = all`, limit 16) active for the whole get run.

| Pair | Control p99 us | Prototype p99 us | Paired delta us | Control rps | Prototype rps | Throughput change | Note |
|---|---:|---:|---:|---:|---:|---:|---|
| 1 | 169 | 219 | +50 | 848,348 | 772,934 | -8.9% | |
| 2 | 189 | 219 | +30 | 803,868 | 776,226 | -3.4% | |
| 3 | 189 | 229 | +40 | 806,470 | 728,383 | -9.7% | |
| 4 | 189 | 209 | +20 | 784,038 | 757,547 | -3.4% | |
| 5 | 189 | 369 | +180 | 788,286 | 665,348 | -15.6% | Disturbed (prototype p99.9 3,199 us vs 459 to 759 us on pairs 1 to 4) |

Median paired delta over all five reported pairs is +40 us, meeting the 60 us target, with
every run scanning 2,212,048 to 2,659,792 export records (minimum 1.92M).

A complete export of the 10M-record log with `idctl audit export` (default `--limit 16`) to
`/dev/null` on an otherwise idle server took **100.24 s** wall time and exited 0 (load 7.85
before the run).

### Sparse filtered scan (5 pairs, carried over)

Exactly one sparse scan connection (`by_id`, 16-filter-probe limit) active for the whole run.

| Pair | Control p99 us | Prototype p99 us | Paired delta us | Control rps | Prototype rps | Throughput change | Note |
|---|---:|---:|---:|---:|---:|---:|---|
| 1 | 179 | 209 | +30 | 785,756 | 704,848 | -10.3% | |
| 2 | 149 | 199 | +50 | 824,321 | 733,529 | -11.0% | |
| 3 | 179 | 219 | +40 | 833,475 | 718,434 | -13.8% | |
| 4 | 179 | 209 | +30 | 755,005 | 665,537 | -11.8% | |
| 5 | 179 | 189 | +10 | 810,663 | 706,158 | -12.9% | |

Sparse page code decodes at most 16 parts and stops at limit 16 just as before (decoded limit
was already 16 and `item_count <= scanned <= 16`), and its carried-over pairs pass 5 of 5 with
median delta +30 us (range +10 to +50 us) and at most 16 filter probes per page.

### Four-exporter overload at 16 records per page (3 pairs, no target)

Four exporter connections at limit 16 active during `get`. Overload has no latency or
throughput target.

| Pair | Control p99 us | Prototype p99 us | Paired delta us | Control rps | Prototype rps | Throughput change | Note |
|---|---:|---:|---:|---:|---:|---:|---|
| 1 | 229 | 399 | +170 | 687,047 | 536,613 | -21.9% | Disturbed (load at bench start 8.12; p99.9 about 3.9 ms on both sides) |
| 2 | 209 | 329 | +120 | 738,913 | 577,609 | -21.8% | |
| 3 | 229 | 299 | +70 | 714,523 | 591,377 | -17.2% | |

With no target, median paired delta is +120 us (pairs +170, +120, +70 us) and prototype get
throughput is down 17.2% to 21.9% relative to paired control.

## Audit retention, cleanup and baseline measurements

Setup: ReleaseSafe binaries for the retention build and a control build from the read-path master
merge (`4bcc32f`). The 10,000,000-record audit log has 1,000,000 preloaded service identities and
2,441 closed-block Bloom filters and block states. For the aged-backlog database all 10M audit
records have wall and record guard times two years in the past and stored prune guard at seed wall
time, so all 10M sequences are eligible at `retention_days = 365`. For the no-eligible database all
10M audit records have fresh wall and record guard times at seed time and zero records are ever
removed (`removed_records = 0` on every no-eligible run). Every run started from a fresh byte copy
of its pristine `data.mdb`. Daemon used 4 workers and 2 crypto threads on CPUs 0-5;
`identityd-bench` used 4 threads, 16 connections, depth 1 on CPUs 6-9. Pre-run load gates and
load values for each set are stated in its subsection, and `errors=0` held on every measured
bench run and warm-up. No latency or throughput target applies to the cleanup comparison pairs.

For the five-pair baseline against master reported below, system load was below 8 before each
daemon start and before each measured phase for pairs 1 and 2, and below 15 before each daemon
start and before each measured phase for pairs 3 to 5 (with no `xz` process at any gate). Every
side also records load after the benches: 8.99 to 12.11 across the 10 sides. `removed_records`
stayed 0 between startup and clean shutdown on all 10 sides. The aged/no-eligible comparison and
filter rebuild tables were measured on the same per-transaction LMDB write and commit body; the
cleanup rate and baseline tables below are from the current build.

### Aged cleanup backlog vs no eligible records (`add_edge_new`, 5 pairs)

Each side runs one daemon session executing measured `add_edge_new` (`--requests 250000`, 35.45
to 37.45 s) followed by measured `get` (`--requests 12000000`, 10.71 to 12.87 s), so aged
backlog cleanup is active throughout both benches (10M backlog never depletes; each aged run
removed 192,512 records by clean shutdown with `cleanup_failures=0`). Cleanup window rates below
are `removed_records` deltas from status around each bench divided by that bench's measured
seconds (finite windows include partial pass boundaries at the edges). Load was below 8 with no
`xz` process before each daemon start and before each measured phase. Every pair is listed.

| Pair | Aged write rps | Aged write p99 us | Aged get p99 us | Aged cleanup write-window records/s | No-eligible write rps | No-eligible write p99 us | No-eligible get p99 us | Paired aged/no-eligible write throughput |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 6,868 | 14,999 | 139 | 3,601 | 6,737 | 15,999 | 319 | 101.94% |
| 2 | 6,676 | 16,999 | 169 | 3,609 | 6,960 | 15,999 | 169 | 95.92% |
| 3 | 6,870 | 14,999 | 149 | 3,602 | 7,000 | 12,999 | 159 | 98.14% |
| 4 | 6,704 | 14,999 | 129 | 3,624 | 7,051 | 12,999 | 159 | 95.08% |
| 5 | 6,727 | 13,999 | 129 | 3,637 | 6,873 | 13,999 | 149 | 97.88% |
| Median | 6,727 | 14,999 | 139 | 3,609 | 6,960 | 13,999 | 159 | 97.88% |

Ranges: aged write rps 6,676 to 6,870, write p99 13,999 to 16,999 us, get p99 129 to 169 us;
no-eligible write rps 6,737 to 7,051, write p99 12,999 to 15,999 us, get p99 149 to 319 us.
Pair 1 no-eligible `get` p99 (319 us) carried an external load spike during that sub-run (get
p99.9 9,299 us versus 229 to 679 us elsewhere); all five pairs are included in the medians.
Paired write throughput ratio median is 97.88% (95.08% to 101.94%, a 2.12% median reduction
while cleanup removes a median 3,609 records/s concurrently with `add_edge_new`). During the
subsequent `get` benches, when write load was not competing for the writer, aged cleanup window
rates were higher: median 4,206 records/s (range 4,138 to 4,366). Paired get p99 differences
(aged minus no-eligible) were -180, 0, -10, -30 and -20 us (median -20 us).

### Highest cleanup rate and supported sustained write rate

Three 45 s windows on the 10M aged-backlog log with no user write load measured `removed_records`
on a persistent status connection every 100 ms (sampler on CPUs 14-15). Every window was
internally consistent (`removed_records` delta equalled `record_count` decrease and `next_seq`
did not change):

Load before each window's daemon start was 7.97, 7.92 and 7.90 (gate below 8). Each window
logged 44 `audit prune pass` summary info lines (one per pass that removed records, each
covering 16 transactions of 256 records, 4,096 records per pass) instead of roughly 688
per-transaction lines.

| Window | Duration s | Removed logical records | Mean rate records/s | Max sliding 1 s rate records/s | Max 200 ms rate records/s |
|---|---:|---:|---:|---:|---:|
| 1 | 44.876 | 176,128 | 3,924.77 | 7,447.64 | 20,479.56 |
| 2 | 44.880 | 176,128 | 3,924.46 | 7,448.63 | 20,479.29 |
| 3 | 44.880 | 176,128 | 3,924.46 | 7,447.97 | 20,479.37 |

Highest sustained mean rate measured is 3,924.77 records/s (about 3,925 records/s over 45 s).
The design budget is 16 transactions of at most 256 logical records per pass (4,096 logical
records per pass) with a 1 s timer between passes while work remains, so long-run sustained
removal is below 4,096 records/s. Sliding 1 s peaks around 7,448 records/s straddle the boundary
between two adjacent passes: the 1 s timer runs from the last step's start, so a pass's tail
transactions and the next pass's head transactions can sit slightly under 1 s apart, placing both
bursts inside one 1 s window; they are short-window peaks, not sustained rates.

Sustained write rate supported: because a single-record recorded operation appends one logical
sequence (and multi-part operations share one logical sequence), sustained removal of about
3,925 logical sequences per second supports a sustained recorded write rate of about 3,900
logical records per second without growing an aged backlog indefinitely. Higher sustained write
rates (for example 6,700 to 7,300 `add_edge_new` records/s on this log) are served by the writer
and outpace retention removal of already-old records, building a backlog during overload that
cleanup drains at about 3,600 records/s while writes run concurrently and about 3,925 records/s
when the writer has no user writes to serve. Cleanup never removes records younger than
retention to raise its rate.

### Filter rebuild transaction cost on the writer

On a fresh 10M-record log with 512 closed blocks of 4,096 records each marked dirty and due
(`last_rebuild` 25 hours before current prune guard, all remaining records fresh and not
eligible for deletion), the daemon rebuilt all 512 blocks within the 50 s observation window in
both runs. Normal cleanup deleted zero records (`audit_cleaned=0`, `cleanup_txns=0`) and zero
cleanup failures occurred. Each rebuild transaction scans 4,096 remaining records from the 10M
log, computes the 16 KiB Bloom filter and exact min/max wall time, writes filter and block state
with `dirty = false` and commits LMDB with sync.

| Run | Filter rebuild transactions | Mean per-transaction time | Max per-transaction time | Total rebuild time |
|---|---:|---:|---:|---:|
| 1 | 512 | 6,814.41 us (6.81 ms) | 13,681 us (13.68 ms) | 3,488,980 us |
| 2 | 512 | 6,657.07 us (6.66 ms) | 14,173 us (14.17 ms) | 3,408,422 us |

A filter rebuild costs about 6.7 ms on average and at most about 14.2 ms observed on this log.
The writer runs one rebuild transaction per loop turn and serves queued writes before the next
maintenance unit, so individual rebuild commits never chain back to back without checking the
write queue. The block scan and record schedules have separate budgets and pause for 1 s after
at most 16 write transactions each (at most 16 record and 16 rebuild transactions per second).

### Removal lateness on a 10M-record log

Real daemon (`retention_days = 1`) on a fresh copy of a 10,000,000-record log with 10 oldest
records (`seq` 1 to 10) having wall and guard timestamp `B0 - 86400 + offset` and 9,999,990
younger records having wall and guard timestamp `B0 - 3600` (inside retention for their guard).
Stored prune guard starts at `B0` (about two hours ahead of wall time, so the guard clock advances
strictly 1x monotonic) and the first 10 records become eligible when guard reaches
`B0 + offset`. `offset = 120` places eligibility at a 60 s timer tick boundary (`120 = 2 x 60`,
pre-run load gate below 8 with load 7.21 to 7.92); `offset = 137` places eligibility between
ticks so removal falls at the next 60 s tick (`180 - 137 = 43 s` phase remainder; pre-daemon or
pre-restart load gate below 16 with recorded load 10.91 to 15.89).

`L1` starts the daemon on the seeded copy with no stored cursor (`first_stored_cursor = 0`).
`L2` runs the daemon once, shuts down cleanly, stores a mid-log cursor `5,000,000` and prune
guard `B0` in prune metadata while stopped, then restarts (`first_stored_cursor = 5,000,000`
confirmed by the sampler on its first status read). Lateness is `rem_guard - target_guard` in
guard seconds, where `rem_guard` is the prune guard reported by `audit status` at the first poll
(20 ms polling interval on CPUs 12-15) that observes `removed_records == 10`. Every run also
verified `removed_records` went 0 to 10 and `record_count` went 10,000,000 to 9,999,990.

| Case | Runs | Guard lateness per run (s) | Median (s) | Poller elapsed from start (s) |
|---|---|---|---:|---|
| L1, offset 120 | 3 | 0.008960, 0.010473, 0.009573 | 0.009573 | 119.560 to 119.721 |
| L2, offset 120, stored cursor 5,000,000 | 3 | 0.007769, 0.009066, 0.009391 | 0.009066 | 119.560 to 119.600 |
| L1, offset 137 | 2 | 43.007888, 43.008593 | 43.008240 | 179.580 to 179.619 |
| L2, offset 137, stored cursor 5,000,000 | 2 | 43.008582, 43.015535 | 43.012059 | 179.680 to 179.703 |

The offset-120 runs land at a timer phase boundary and are removed at that check; the offset-137
runs measure the general phase remainder (43.0 s of at most 60 s). In both cases removal time is
independent of the 9,999,990 young records in the log and unaffected by a stored cursor in the
middle of the log.

### Idle maintenance pass cost on a 10M-record log

Standalone harness on a fresh copy of the 10M-record fresh log (`retention_days = 365`, all
records young so no records are eligible, 2,441 existing closed-block `0x11` block states).
Each timed sample ran writer maintenance steps from the start until both the record sweep
and the block scan had each finished and reached their 60 s idle timer (driven through the
writer's `next_cleanup_mono_ns` maintenance deadline, with the injected clock fixed at the
stored prune guard). The record sweep and block scan schedules have separate due times and
separate 60 s timers; on this all-young log the block scan dominates sample length. Each run
warmed up 10 samples then timed 100 samples, measuring full wall time per sample and the
longest single maintenance step inside each sample. Harness ran on CPUs 12-15 in ReleaseSafe
with five runs back to back (1-minute system load 10.42 before all five runs); no write
transaction is committed in these idle samples.

| Run | Steps per sample (min/mean/max) | Sample mean us | Sample p50 us | Sample min to max us | Longest single step mean us (p50) | Longest single step max us (in sample) |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 11 / 11.00 / 11 | 925.108 | 923 | 910 to 979 | 103.321 (103) | 141 |
| 2 | 11 / 11.00 / 11 | 587.969 | 530 | 520 to 865 | 63.823 (60) | 98 |
| 3 | 11 / 11.00 / 11 | 1,079.122 | 953 | 913 to 2,051 | 132.216 (116) | 238 |
| 4 | 11 / 11.00 / 11 | 1,147.332 | 957 | 913 to 4,034 | 181.164 (116) | 2,669 |
| 5 | 11 / 11.00 / 11 | 943.686 | 916 | 900 to 1,695 | 112.549 (103) | 219 |
| Median of runs | 11 / 11.00 / 11 | 943.686 | 923 | - | 112.549 (103) | - |

Across all 500 timed samples: every sample took 11 steps (10 block-scan steps of at most 256
states covering the 2,441 block states plus the interleaved record sweep step). Sample means
ranged from 587.969 to 1,147.332 us (median of run means 943.686 us, median of run p50s
923 us), and the longest single step observed anywhere was 2,669 us (2.67 ms, run 4 under
external load variance; other runs' single-step maxima were 141, 98, 238 and 219 us). A due
filter rebuild commits at most one rebuild per loop turn so queued writes run between
rebuilds. Each schedule has its own 60 s idle timer set when its own work ends, so a due block
behind clean states is rebuilt at most 60 seconds after it becomes due plus one full scan with
due blocks in front of it, independent of the record sweep backlog.

### Baseline vs master without eligible records (5 pairs)

Five alternating pairs between the retention build and master control (`4bcc32f`) on identical
fresh-copy 10M-record logs with zero eligible records. `get` used 12,000,000 requests (12.30 to
16.26 s on retention, 12.32 to 14.94 s on master) and `add_edge_new` used 250,000 requests
(35.04 to 36.86 s on retention, 35.46 to 36.70 s on master), all at 4 threads, 16 connections,
depth 1 and `errors=0`. Delta is retention minus master. Pre-run load gates were below 8 for
pairs 1 to 2 (`load_pre_meas` 7.66 to 7.98) and below 15 for pairs 3 to 5 (`load_pre_meas` 10.73
to 12.06), with `no xz` at every gate.

| Pair | Master get p99 us | Retention get p99 us | Paired get p99 delta us | Master `add_edge_new` rps | Retention `add_edge_new` rps | Retention/master write throughput | Master / retention add p99 us |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | 179 | 199 | +20 | 7,041 | 6,783 | 96.34% | 16,999 / 13,999 |
| 2 | 169 | 179 | +10 | 6,813 | 6,893 | 101.17% | 15,999 / 14,999 |
| 3 | 229 | 299 | +70 | 6,815 | 6,812 | 99.96% | 15,999 / 14,999 |
| 4 | 229 | 169 | -60 | 7,050 | 7,134 | 101.19% | 14,999 / 14,999 |
| 5 | 169 | 169 | 0 | 6,953 | 7,051 | 101.41% | 16,999 / 13,999 |

Median paired get p99 delta is +10 us (range -60 to +70 us); median absolute get p99 is 179 us on
both sides (range 169 to 229 us on master and 169 to 299 us on retention). Pair 3 (get p999
7,799 us on retention and 4,899 us on master) and pair 4 master side (get p999 5,699 us) carried
external load spikes during the sub-run; all five pairs are included in the medians. Median
paired `add_edge_new` throughput ratio is 101.17% (range 96.34% to 101.41%, median absolute
throughput 6,893 rps on retention and 6,953 rps on master); median write p99 is 14,999 us on
retention (range 13,999 to 14,999) and 15,999 us on master (range 14,999 to 16,999). Without
eligible records, retention maintenance does not measurably change `get` p99 or write
throughput against master.

### Direct `kind = by_client` scan of 10M records

Measured once on an idle server (`retention = forever` so cleanup does not run) with a single
sequential client issuing `kind = by_client` at limit 16 for a client name held by all
10,000,000 records. Daemon on CPUs 0-5 and client on CPUs 12-15, load 4.76 before the run and
5.54 after: measured **49.34 s** (`49.342 s`), **625,001 pages** (625,000 pages of 16 items plus
one final empty `more = false` page), `items = 10,000,000`, `scanned = 10,000,000`,
`filters_probed = 0`, `block_states_read = 0`, `passes = 1` and `errors = 0`.

## Notes

- Latency is queue-to-reply-parse per request. At fixed throughput,
  Little's law makes latency equal requests in flight divided by
  throughput: 64 connections at depth 32 hold 2048 requests in flight, so
  depth-32 latencies reflect server throughput, not network round trips.
- With group commit a connection's create and delete (`create_delete`) can
  share one group; at depth 1 the 64 connections give the writer groups of
  at most 64 writes, at depth 32 of up to 1024.
- In `mix`, a read waits while writes sent earlier on its own connection
  are in flight (read-your-writes), so the 2 percent writes set the p99.
- The host is shared; run-to-run spread of the read workloads is 10 to
  40 percent, larger than the differences between the baseline and the
  writer-thread reads.

## Audit expunge under maintenance measurements

Step 4 acceptance measurement on LMDB-backed ReleaseSafe binaries. Current
outcome after bounded maintenance filter rebuilds: **both targets are met** on
the complete post-fix 5-pair set (median paired write p99 ratio **1.3750**
against target at most 1.5, range 1.3334 to 1.4000 with all 5 pairs <= 1.5; median
paired get p99 delta **+20 us** against target at most +60 us, range 0 to +30 us).
One post-fix set was run and met the target, so measurement stopped without any
write-path tuning or altered parameters. Pre-fix sets at commit `e7c9e65` (a
complete set with write p99 median ratio 1.6000 and an earlier incomplete set)
are retained below with all values and reasons; every set run is reported.

### Open-block redacting step time before and after bounded rebuilds

Target records inside an open block full of multi-part deletions, measured
directly on `runExpungeStep` in LMDB ReleaseSafe (`writer-tests` bench test,
writer thread idle, maintenance clock advanced to due times between steps so
every step runs immediately). Method identical before and after:

- Open block 0 holds exactly 4,000 logical `delete_identity` sequences (seqs
  1..4,000, `next_seq = 4,001` at job start). Each sequence has `p` parts with
  7 membership edges per part (`part` 0..`p-1`, `more` on all but the last
  part, `id` of an account string), so `p` = 1, 8, 32 and 147 parts per
  deletion (roughly 7, 56, 224 and 1,029 memberships per deleted account).
  Only 4 records name the expunge target (part 0 `id` of seqs 7, 1,013, 2,027
  and 3,991); all other records and edges use non-target ids. Fresh LMDB
  database per run with a 3 GiB map, startup open-block rebuild done before
  job creation, then one expunge job run to completion.
- Per-step duration measured with `std.time.Timer` around each `runExpungeStep`
  call. A step is counted redacting when `records_changed` advanced during
  it. Two fresh runs per part count. Host monotonic clock readings here are
  coarsely quantized (short steps often read 0 ns, non-zero samples cluster
  around 10 ms ticks), so two-run means and maxima are approximate; raw
  per-redacting-step samples in ns are listed below the table for exactness.

Average redacting step (two runs, ms) and slowest redacting step across both
runs (ms):

| Parts per deletion | Before avg redacting (two runs) | After avg redacting (two runs) | Before max redacting | After max redacting |
|---|---|---|---|---|
| 1 | 16.67 / 21.30 | 9.39 / 3.34 | 27.56 | 12.29 |
| 8 | 121.01 / 107.49 | 7.23 / 4.60 | 143.51 | 12.19 |
| 32 | 357.15 / 375.19 | 4.66 / 5.35 | 439.66 | 13.43 |
| 147 | 1,667.09 / 1,893.17 | 2.50 / 8.40 | 2,045.35 | 14.81 |

- Before change: redacting step time grew roughly linearly with total parts
  decoded (4,000, 32,000, 128,000 and 588,000 parts), from ~17-21 ms at 1 part
  to ~1.67-1.89 s average and 2.05 s max at 147 parts. Non-redacting steps were
  at most 10.21, 14.10, 16.88 and 20.00 ms max per part count.
- After change: redacting step averages are all ~2.5 to 9.4 ms and the slowest
  redacting step across all part counts is **14.81 ms**; step time no longer
  grows with parts. Non-redacting step maxima were 10.00, 15.49, 18.48 and
  16.31 ms for 1, 8, 32 and 147 parts. Number of redacting steps was 3 (1 part)
  or 4 (8, 32, 147 parts) per job.
- Raw per-redacting-step durations in ns (run 0, run 1):
  - 1 part: before `[19998742,20014096,10000325]`, `[27559602,20781920,15556087]`; after `[12294294,8828890,7050073]`, `[10018794,0,0]`.
  - 8 parts: before `[121005642,129852185,143506816,89695220]`, `[129939438,130006435,99997308,70000651]`; after `[6659116,12189057,10057291,0]`, `[8483477,0,0,9935112]`.
  - 32 parts: before `[343811177,350002901,429999165,304787001]`, `[439663626,329403501,361679520,370014201]`; after `[0,11773178,0,6860821]`, `[0,0,7951245,13433294]`.
  - 147 parts: before `[1580010137,1735695233,1662737487,1689933718]`, `[2045350597,1929586163,1991360289,1606376573]`; after `[9999954,0,0,0]`, `[14813505,0,11486025,7296240]`.

### Method and dataset (same for all sets)

- Build and pinning: ReleaseSafe `identityd`, `idctl`, `identityd-bench` and
  `audit-seed-tool`. Daemon pinned with `cpuset -l 0-11`; `identityd-bench` run
  under `cpuset -l 12-19`. Status sampling and `idctl` admin calls run pinned
  under `cpuset -l 0-11` so sampling never steals benchmark CPU time on CPUs
  12-19.
- Load generator: one `identityd-bench` process per run with `--threads 4
  --connections 16 --depth 1` (16 non-blocking connections per worker thread
  per bench convention, depth 1) and `--workload mix:add_edge_new=50,get=50`
  (50% recorded `add_edge_new` writes naming only fresh edge endpoint ids not
  equal to any expunge target, and 50% `get` on preloaded identities), plus
  `--preload 1000000 --preload-mode existing --duration-ms 6000`. Bench stops
  issuing new requests after 6,000 ms and drains in-flight requests, so every
  run's measured seconds is slightly above 6.000 s (all at least 6.005 s, over
  the 5 s minimum). `--key-offset` is a multiple of 5,000,000 per run so
  `add_edge_new` creates fresh edge keys on every run while `get` key modulo
  1,000,000 visits the same uniform key range in every run. Mix workloads also
  record per-op histograms and emit `op_detail` lines (`p50_us`, `p99_us`) for
  `add_edge_new` and `get` separately, giving both per-op percentiles from one
  process at the specified concurrency.
- Identities and log: 1,000,000 preloaded service-account identities
  (`svc:bench-pre-%08d`, inserted offline by `audit-seed-tool` without audit
  records), then 500 full closed audit blocks of 4,096 records each (2,048,000
  contiguous closed sequences, no sequence gaps) plus one open-block filler
  record (`next_seq = 2,048,002` at seed). Every closed block has exact
  `0x10` filter and non-dirty `0x11` state at seed.
- Interleaved target layout: block `b` with `b % 10` in `{0,2,4,6,8}` is a target
  block for group `k = (b % 10) / 2`. Group `k`'s target id is
  `u:exp-bench-target-group-<k>-person-data`; it appears at every fourth record
  (`j % 4 == 0`, 1,024 records per block) in its 50 blocks (`b % 10 == 2k`).
  Thus for any one job's target id, 50 of 500 closed blocks (10%) have positive
  filters and **90% of closed block filters are negative** (most filters
  negative). All non-target positions hold non-target ids. Target records
  carry `guard_sec = now - 2 days` (old guard, so the record sweep guard check
  does not stop at them) and `wall_sec = now + 1 day` (future wall, so cleanup
  skips them as wall-young and keeps them for expunge). All other seeded audit
  records carry wall and guard `now - 2 days` and are immediately eligible
  under `retention_days = 1`. Each target group therefore contains exactly
  51,200 target records for expunge to rewrite while aged records are removed
  around them.
- Baseline runs (`B`): daemon restarted with `[audit] retention_days = forever`
  and no expunge job started; status checked before run with
  `expunge_running = false`, and verified after run that `removed_records` did
  not change during the baseline run.
- Maintenance runs (`M`): daemon restarted with `retention_days = 1` and fresh
  config, pre-run host readiness verified, then one `idctl audit expunge
  <target_k>` request issued (id typed once from stdin to `idctl` prompt)
  returning a receipt id; bench starts only after `expunge_running` is true and
  `expunge_steps >= 1`. After bench and status sampling finish, the harness
  waits for the job to complete before stopping the daemon for the next pair,
  verifying `expunge_last_receipt_id` equals the accepted receipt id,
  `expunge_last_records_changed == 51200`, `expunge_last_fields_redacted ==
  51200` and zero failures. All five jobs in each complete set met those completion
  and exact-total checks.
- Pairing and summary statistic: five pairs in order `B1, M1, B2, M2, ... B5,
  M5` (baseline then maintenance in each pair, on the same database re-seeded
  fresh per set). Per-pair ratio is `M.write_p99 / B.write_p99` and delta is
  `M.get_p99 - B.get_p99`; set summary uses the median of the five paired
  values (range and per-pair values also reported).
- Pre-run host rule: immediately before each benchmark run the harness polls
  until 1-minute load average (`vm.loadavg` first field) is strictly below 8
  and `ps` shows zero processes with command name `xz`; recorded pre-run load
  1 values below are all `< 8` and `xz` count was `0` for every listed run.
  Higher 5- and 15-minute load averages (about 8.48 to 9.19 in the post-fix set
  and 8.94 to 10.55 in pre-fix set 2) reflect
  other jobs running on the shared 20-CPU host; external jobs also spiked host
  load above 8 during runs, which is part of the measured environment and is
  stated plainly as a caveat on interpreting ratios.
- Proof from counters per maintenance run (all true for every listed M run in
  all sets):
  - One expunge job active during whole run: `expunge_running` is true in every
    sample from before bench launch to after bench exit, and
    `expunge_last_receipt_id` never changes across those samples (the running
    job never finished or got replaced mid-run).
  - Expunge work advances in early, middle and late parts: `expunge_steps` is
    strictly higher at end than start and positive in all three time spans of
    the run (`step spans` columns below, each span ~2 s).
  - Cleanup pass actively removing records during whole run: cumulative
    `removed_records` increases from start to end and has positive deltas in
    all three spans (`removed spans` columns).
  - Skip-negative-filter behavior observed in the run itself:
    `expunge_blocks_skipped` increases during the run (`skipped delta`) while
    `expunge_filters_probed` advances far more than positive blocks scanned;
    every listed M run skipped 132 to 198 negative closed blocks during the
    measured window alone.
  - No errors: bench `errors=0` in every run and `expunge_failures = 0` in
    every sample and after completion.

### Post-fix complete set (5 pairs, all runs valid; both targets met)

Run on the ReleaseSafe binaries after bounded maintenance filter rebuilds with
the unchanged workload, dataset layout, budgets and pre-run rule (load 1 < 8 and
zero `xz` before each run; maintenance harness checked host readiness before job
creation and again immediately before bench, both passing with `xz = 0`). Every
pre-run 1-minute load average was below 8 (full tuples `{ load1 load5 load15 }`
for B/M pairs 1 to 5: `{7.63 8.86 9.19}/{7.50 8.82 9.18}`,
`{7.04 8.65 9.11}/{7.35 8.69 9.12}`, `{7.79 8.72 9.12}/{7.78 8.68 9.10}`,
`{7.10 8.48 9.02}/{7.25 8.49 9.02}`, `{7.82 8.55 9.03}/{7.91 8.56 9.03}`).
Measured bench seconds were 6.004 to 6.010 and `errors = 0` in every run.

| Pair | Run | pre load1 | sec | rps | write p50 | write p99 | write rps | get p50 | get p99 | get rps | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | B | 7.63 | 6.005 | 15259 | 8399 | 12999 | 7635 | 74 | 229 | 7624 | 0 |
| 1 | M | 7.50 | 6.006 | 12307 | 9799 | 17999 | 6163 | 77 | 259 | 6143 | 0 |
| 2 | B | 7.04 | 6.008 | 12040 | 10999 | 14999 | 6034 | 75 | 249 | 6006 | 0 |
| 2 | M | 7.35 | 6.008 | 11082 | 11999 | 20999 | 5541 | 75 | 269 | 5541 | 0 |
| 3 | B | 7.79 | 6.007 | 12331 | 10999 | 14999 | 6174 | 72 | 219 | 6156 | 0 |
| 3 | M | 7.78 | 6.007 | 11869 | 9999 | 19999 | 5948 | 76 | 229 | 5921 | 0 |
| 4 | B | 7.10 | 6.010 | 12079 | 10999 | 14999 | 6054 | 73 | 229 | 6024 | 0 |
| 4 | M | 7.25 | 6.004 | 11425 | 10999 | 19999 | 5722 | 73 | 229 | 5705 | 0 |
| 5 | B | 7.82 | 6.006 | 11668 | 10999 | 15999 | 5846 | 73 | 239 | 5823 | 0 |
| 5 | M | 7.91 | 6.010 | 11305 | 10999 | 21999 | 5661 | 75 | 259 | 5644 | 0 |

Paired comparisons:

| Pair | write p99 B (us) | write p99 M (us) | write ratio M/B | get p99 B (us) | get p99 M (us) | get delta M-B (us) | pair meets both targets |
|---|---|---|---|---|---|---|---|
| 1 | 12999 | 17999 | 1.3846 | 229 | 259 | 30 | yes |
| 2 | 14999 | 20999 | 1.4000 | 249 | 269 | 20 | yes |
| 3 | 14999 | 19999 | 1.3334 | 219 | 229 | 10 | yes |
| 4 | 14999 | 19999 | 1.3334 | 229 | 229 | 0 | yes |
| 5 | 15999 | 21999 | 1.3750 | 239 | 259 | 20 | yes |

Summary statistics for the post-fix set (median of 5 pairs unless stated):

- Paired write p99 ratio: **median 1.3750** (exact 1.3750234), range 1.3334 to
  1.4000 (all 5 of 5 pairs <= 1.5). Write p50 ratios M/B: `[1.1667, 1.0909,
  0.9091, 1.0, 1.0]`, median 1.0. Overall throughput M/B ratios: `[0.8065,
  0.9204, 0.9625, 0.9459, 0.9689]`, median 0.9459 (baseline rps range 11,668 to
  15,259; maintenance 11,082 to 12,307).
- Paired get p99 delta: **median +20 us**, range 0 to +30 us (all 5 of 5 pairs
  <= +60 us; get target met). Get p50 deltas M-B (us): `[3, 0, 4, 0, 2]`, median
  +2 us.
- Combined target (`median write ratio <= 1.5` and `median get delta <= 60 us`)
  is **true**.

Counter proofs per maintenance run in the post-fix set (deltas over the run
window from pre-bench status to post-bench status; span deltas for each ~2 s
third):

| Pair | steps delta | redacted delta | filters delta | skipped delta | removed delta | step spans | removed spans | final job filters | final job steps | final job skips |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 83 | 21248 | 200 | 180 | 20480 | [35, 32, 32] | [8192, 12288, 8192] | 520 | 204 | 470 |
| 2 | 82 | 20992 | 200 | 180 | 20480 | [34, 32, 32] | [8192, 8192, 8192] | 537 | 206 | 479 |
| 3 | 82 | 20992 | 200 | 178 | 24576 | [34, 32, 32] | [9728, 8192, 10496] | 556 | 204 | 487 |
| 4 | 71 | 18176 | 170 | 139 | 18176 | [27, 32, 32] | [6656, 8192, 8192] | 573 | 208 | 496 |
| 5 | 70 | 17920 | 170 | 132 | 19456 | [26, 32, 31] | [7424, 8192, 8704] | 591 | 206 | 506 |

For every post-fix M run: one job stayed running with unchanged receipt id in
every sample from pre-bench to post-bench, `expunge_steps` and `removed_records`
advanced positively in all three ~2 s spans and overall, `expunge_blocks_skipped`
increased (132 to 180 skipped negative filters during the measured window),
final job `records_changed = 51200`, `fields_redacted = 51200`, receipt matched
the request reply and `expunge_failures = 0` in every sample and after. No other
acceptance set was run after this one (target met, no tuning).

### Pre-fix complete set 2 at e7c9e65 (5 pairs, all runs valid; write p99 target missed)

Pre-run loads and latencies (latency columns in microseconds; throughput in
requests/s overall and per op):

| Pair | Run | pre load1 | sec | rps | write p50 | write p99 | write rps | get p50 | get p99 | get rps | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | B | 7.88 | 6.008 | 15055 | 8499 | 12999 | 7539 | 74 | 249 | 7518 | 0 |
| 1 | M | 7.73 | 6.013 | 11336 | 10999 | 24999 | 5678 | 73 | 249 | 5658 | 0 |
| 2 | B | 7.82 | 6.008 | 12043 | 10999 | 14999 | 6035 | 71 | 219 | 6007 | 0 |
| 2 | M | 7.59 | 6.005 | 10936 | 10999 | 21999 | 5465 | 73 | 239 | 5471 | 0 |
| 3 | B | 7.85 | 6.007 | 12033 | 10999 | 14999 | 6030 | 74 | 239 | 6004 | 0 |
| 3 | M | 7.86 | 6.009 | 10767 | 10999 | 23999 | 5383 | 76 | 269 | 5384 | 0 |
| 4 | B | 7.46 | 6.009 | 11953 | 10999 | 13999 | 5990 | 74 | 219 | 5963 | 0 |
| 4 | M | 7.24 | 6.007 | 10925 | 10999 | 22999 | 5462 | 77 | 249 | 5464 | 0 |
| 5 | B | 7.04 | 6.008 | 11573 | 10999 | 17999 | 5798 | 71 | 239 | 5776 | 0 |
| 5 | M | 7.37 | 6.009 | 10502 | 11999 | 25999 | 5249 | 75 | 289 | 5253 | 0 |

Paired p99 comparison for set 2:

| Pair | write p99 B (us) | write p99 M (us) | write ratio M/B | get p99 B (us) | get p99 M (us) | get delta M-B (us) | pair meets both targets |
|---|---|---|---|---|---|---|---|
| 1 | 12999 | 24999 | 1.9231 | 249 | 249 | 0 | no (write) |
| 2 | 14999 | 21999 | 1.4667 | 219 | 239 | 20 | yes |
| 3 | 14999 | 23999 | 1.6000 | 239 | 269 | 30 | no (write) |
| 4 | 13999 | 22999 | 1.6429 | 219 | 249 | 30 | no (write) |
| 5 | 17999 | 25999 | 1.4445 | 239 | 289 | 50 | yes |

Summary statistics for set 2 (median of 5 pairs unless stated):

- Paired write p99 ratio: **median 1.6000**, range 1.4445 to 1.9231 (2 of 5
  pairs <= 1.5; median above 1.5 target). Write p50 ratios M/B: `[1.2942, 1.0,
  1.0, 1.0, 1.0909]`, median 1.0. Overall throughput M/B ratios: `[0.7530,
  0.9081, 0.8948, 0.9140, 0.9075]`, median 0.9075 (baseline rps range 11,573 to
  15,055; maintenance 10,502 to 11,336).
- Paired get p99 delta: **median +30 us**, range 0 to +50 us (all 5 pairs <=
  +60 us; get target met). Get p50 deltas M-B (us): `[-1, 2, 2, 3, 4]`, median
  +2 us.
- Combined target (`median write ratio <= 1.5` and `median get delta <= 60 us`)
  is **false** (write target missed).

Counter proofs per maintenance run in set 2 (deltas over the run window from
pre-bench status to post-bench status; span deltas for each ~2 s third):

| Pair | steps delta | redacted delta | filters delta | skipped delta | removed delta | step spans | removed spans | final job filters | final job steps | final job skips |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 84 | 21504 | 210 | 189 | 20480 | [36, 32, 32] | [8192, 12288, 8192] | 519 | 205 | 469 |
| 2 | 84 | 21504 | 210 | 189 | 20480 | [32, 32, 34] | [8192, 8192, 8192] | 537 | 203 | 479 |
| 3 | 83 | 21248 | 200 | 180 | 20480 | [35, 32, 32] | [8192, 11776, 8192] | 554 | 204 | 488 |
| 4 | 83 | 21248 | 200 | 174 | 20480 | [35, 32, 32] | [8192, 10496, 8192] | 571 | 206 | 497 |
| 5 | 84 | 21504 | 200 | 167 | 20480 | [36, 32, 32] | [8192, 10240, 8192] | 587 | 209 | 505 |

For every set 2 M run: final job `records_changed = 51200`, `fields_redacted =
51200`, receipt matched the request reply, `expunge_failures = 0` throughout
and after, and every M run's `expunge_write_txns` limit was respected by
writer scheduling (expunge paused its own schedule 1 s after each 16 write
transactions).

### Pre-fix earlier set 1 at e7c9e65 (incomplete: 4 complete pairs and one unpaired baseline)

Set 1 used the identical dataset, workload, target size and budgets. Its load
wait had a 900 s timeout and, for maintenance runs, was placed after starting
the expunge job. Set 1 completed 4 full pairs plus baseline 5 and then aborted
before running maintenance 5: pair 5 maintenance's expunge job had already
started, then the pre-run load wait never saw 1-minute load below 8 for 900 s
(last observed loadavg `{ 10.60 13.46 12.39 }`, `xz = 0`) so pair 5 maintenance
benchmark never ran and set 1 produced no 5-pair summary. Set 1 is therefore
incomplete and is NOT used as an acceptance set or as a 5-pair verdict; it is
reported here in full because it was run. Set 2 was run afterwards with the
same workload and limits, with load check before job start so a job cannot
expire during a load wait and a 3600 s load-wait timeout (plus the second
pre-bench load check immediately before bench was also present in set 2's
maintenance path, both passing load < 8 within ~40 ms). Set 2 completed all 5
pairs and is the complete set whose target result is reported above.

Set 1 measured runs (all valid individually, `errors = 0`, durations >= 6.006 s):

| Pair | Run | pre load1 | sec | rps | write p50 | write p99 | write rps | get p50 | get p99 | get rps | errors |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | B | 5.95 | 6.008 | 15571 | 8199 | 11999 | 7791 | 70 | 219 | 7780 | 0 |
| 1 | M | 6.20 | 6.010 | 11557 | 10999 | 21999 | 5788 | 78 | 239 | 5768 | 0 |
| 2 | B | 7.52 | 6.007 | 11983 | 10999 | 16999 | 6004 | 72 | 209 | 5978 | 0 |
| 2 | M | 7.32 | 6.007 | 11137 | 10999 | 23999 | 5571 | 76 | 249 | 5566 | 0 |
| 3 | B | 7.95 | 6.010 | 12295 | 10999 | 14999 | 6156 | 71 | 219 | 6139 | 0 |
| 3 | M | 7.79 | 6.007 | 10951 | 10999 | 22999 | 5472 | 77 | 249 | 5478 | 0 |
| 4 | B | 7.30 | 6.006 | 12282 | 10999 | 14999 | 6153 | 71 | 249 | 6130 | 0 |
| 4 | M | 7.36 | 6.009 | 11106 | 10999 | 23999 | 5553 | 74 | 239 | 5553 | 0 |
| 5 | B | 7.97 | 6.008 | 11302 | 11999 | 18999 | 5658 | 71 | 249 | 5643 | 0 |

Set 1 partial pair ratios/deltas (only 4 pairs, not a 5-pair median):

| Pair | write p99 ratio M/B | get p99 delta M-B (us) | write p50 ratio M/B | get p50 delta M-B (us) |
|---|---|---|---|---|
| 1 | 1.8334 | 20 | 1.3415 | 8 |
| 2 | 1.4118 | 40 | 1.0 | 4 |
| 3 | 1.5334 | 30 | 1.0 | 6 |
| 4 | 1.6000 | -10 | 1.0 | 3 |

Set 1 maintenance counter proofs also all held on every completed M run:

| Pair | steps delta | redacted delta | filters delta | skipped delta | removed delta | step spans | removed spans | final job filters | final job steps | final job skips |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 89 | 22784 | 220 | 198 | 21248 | [32, 32, 41] | [8960, 8192, 8192] | 520 | 203 | 470 |
| 2 | 87 | 22272 | 210 | 189 | 20736 | [29, 32, 42] | [7936, 8192, 8192] | 537 | 205 | 479 |
| 3 | 84 | 21504 | 200 | 180 | 20480 | [35, 32, 32] | [8192, 9728, 8192] | 555 | 204 | 490 |
| 4 | 70 | 17920 | 170 | 143 | 19968 | [27, 32, 32] | [7936, 8192, 8192] | 572 | 207 | 499 |

Every set 1 completed job also redacted all 51,200 target records and matched
its request receipt id with zero failures.
