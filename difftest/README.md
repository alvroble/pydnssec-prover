# difftest: differential harness against the Rust reference

Runs the same DNSSEC proof bytes through both implementations and requires them to agree exactly:

* `dnssec-prover` 0.6.11, Matt Corallo's Rust crate, the reference,
* `pydnssec_prover`, the Python port in this repo, the thing under test.

Compared, per proof: the accept or reject decision, the specific error on reject, `valid_from`,
`expires`, `max_cache_ttl`, the full set of verified records including name, type and rdata byte
for byte, and the output of `resolve_name`. For a valid proof, the JSON from the public
`verify_byte_stream(proof, name)` must equal the JSON from the same function in the reference's
uniffi binding, field for field. The harness compares that JSON only when both sides accept the
proof, so its error strings are not compared. The binding writes Debug names such as `Invalid`, and
the port writes `invalid`, which `tests/test_bip353.py` requires. Any difference is a failure.

It is a hard oracle rather than a reading of the RFCs. That matters for DNSSEC, where the
dangerous bugs are not "the signature check is wrong" but "a record that had to be present was
absent and nobody noticed".

## Running it

```
pytest difftest/                          # the whole suite, exits non-zero on any divergence
pytest difftest/ -k corpus                # only the corpus cases
pytest difftest/ -m mutation              # only the mutated-bytes differential
python3 difftest/run.py                   # the same comparison as a report, table plus details
python3 difftest/run.py --quiet           # table only
python3 difftest/run.py --json            # machine readable, for CI artifacts
python3 difftest/run.py --repeat 5        # flag any case that is not deterministic across runs
python3 difftest/reduce.py <case>         # shrink a diverging proof to a minimal one
python3 difftest/mutants.py --write       # dump diverging mutated proofs to difftest/repro/
```

Dependencies: pytest and the standard library on the Python side, a Rust toolchain on the
reference side. Nothing else. `run.py` and `pytest` run `cargo build --release --locked` every
time, so cargo rebuilds the reference binary whenever its source changes. They build online, since
a fresh cargo cache has none of the locked dependencies. Set `DIFFTEST_OFFLINE=1` to add
`--offline` once they are cached, or `DIFFTEST_AUTOBUILD=0` to use an existing binary as is.
`oracle/rust-toolchain.toml` pins Rust 1.99.0, and `rustup toolchain install` in `difftest/oracle`
installs it.

`pyproject.toml` sets `testpaths = ["tests"]`, so a bare `pytest` will not pick this up. CI names
the directory explicitly instead, leaving `pytest` alone for anyone who only wants the validator
tests.

### Pinning the port under test

A baseline that moves is not a baseline. To measure a specific commit rather than whatever is in
the working tree:

```
python3 difftest/run.py --rev HEAD
DIFFTEST_PORT_REV=HEAD pytest difftest/
DIFFTEST_PORT_SRC=/some/other/src pytest difftest/
```

`--rev` extracts `src/` at that commit into `difftest/.portsnap/<sha>/` and tests that copy. The
report header states which tree it measured, and says so when the working tree is dirty.

## The corpus

A pinned copy lives in `difftest/corpus` and is used by default, so a clean checkout runs the
whole suite with no setup. It is 44 cases: 31 live proofs, 6 live negatives, BIP 353's own 5
example proofs, and 2 proofs from a zone in the middle of an algorithm rollover. `INDEX.json`
records the sha256 every blob must have, and `test_corpus_blob_matches_its_recorded_digest` checks
all 38 of them.

To run against a different or freshly captured corpus:

```
DIFFTEST_CORPUS=/path/to/corpus pytest difftest/
```

With no corpus at all the suite fails with that message rather than skipping quietly; set
`DIFFTEST_ALLOW_NO_CORPUS=1` for a skip instead.

The five BIP 353 proofs are read from `tests/data/bip353`, where `tests/test_bip353.py` also
runs them. The corpus holds no second copy.

The two rollover proofs are read from `tests/data/rollover`, where `tests/test_rollover.py` also
runs them. They are mattcorallo.com. with a TXT record signed both by its published key and by an
algorithm 14 key not yet in its DNSKEY set, which dnssec-prover 0.6.11 must skip rather than
reject. `upstream_fixtures/` rebuilds them from the fixtures of that release's own unit test,
`check_rrsig_from_unpublished_key_is_ignored`; see the header of its `src/main.rs`.

Six of the 44 cases carry no proof bytes. They are names for which the reference could not
*build* a proof at all: NXDOMAIN, NODATA, Cloudflare NSEC black lies. There is nothing to replay
offline, so a bytes-in differential cannot cover them.

The live half was captured from real DNS with a private tool of ours, which is why it is pinned
here rather than regenerated on demand: re-capturing produces different bytes every time, since
signature windows move.

## The clock-pinning rule

Read this before filing a bug against a failing case.

Live proofs expire. Cloudflare-signed chains in this corpus are stale within about 1.3 days, the
rest within about two weeks, and all five BIP 353 example proofs expired in August 2025.

Nothing in this harness is judged against `now`. Each case is judged at a time pinned inside its
own recorded `valid_from .. expires` window from `INDEX.json`, specifically the midpoint. This is
safe because `verify_rr_stream` in both implementations deliberately does not apply a wall-clock
check: it returns the signature window and leaves the decision to the caller. The harness applies
that layer itself, at the pinned time, identically to both sides, and pins `time.time()` for the
duration of each Python run so a future internal clock check cannot turn the suite red on a date
that has nothing to do with the port. `test_expired_proofs_still_validate_on_both_sides` asserts
the property directly.

A case failing only because it aged is not a finding. The report prints staleness as a note. If
you are about to re-capture the corpus to make something go green, check first whether the only
thing wrong is the date.

## What is in here

```
corpus/               the pinned proofs, with INDEX.json recording each blob's sha256
oracle/               the Rust reference side, links dnssec-prover 0.6.11
  src/main.rs           batch line protocol on stdin, one JSON result per line
pyside.py             the Python side, same JSON schema, so the two are directly comparable
harness.py            corpus loading, clock pinning, the comparator, the wall-clock layer
run.py                the report and the exit code
test_difftest.py      the pytest suite, including the harness's own self-tests
conftest.py           fixtures, and the DIFFTEST_PORT_REV pin
reduce.py             record-level delta debugging, shrinks a diverging proof
mutants.py            deterministic mutated proofs, and dumps the diverging ones
```

Records are compared by their canonical wire encoding, produced by each implementation's own
`write_rr(rr, 0, out)` with the TTL zeroed, plus the name and numeric type as that implementation
stores them. Comparing rendered JSON or `str()` would hide encoding bugs, which is the whole
reason this exists.

A Python exception is reported as `result="crash"` and is never folded into a plain `"invalid"`.
A port that raises `IndexError` where the reference returns `Err(Invalid)` has a real bug even
though both reject the proof.

The comparator self-tests are written against synthetic results rather than the port's current
bugs, so fixing the port cannot silently blind them.

## Baseline

Reference `dnssec-prover` 0.6.11, live corpus captured 2026-09-02. Of the 44 corpus cases, 38 have
proof bytes and 6 are negatives that every run reports as SKIP. Each count comes from the command
beside it, at this commit:

```
python3 difftest/run.py                                  # 38 MATCH   0 DIVERGE
python3 difftest/run.py --rev 028d6a3                    # 24 MATCH  14 DIVERGE, main before #3
python3 difftest/run.py --rev 4308c46                    # 30 MATCH   8 DIVERGE, main before #5
python3 difftest/run.py --rev 39d8ff8                    # 37 MATCH   1 DIVERGE, before 0.6.11
pytest difftest/ -m mutation                             #  0 of 250 mutants diverge
DIFFTEST_PORT_REV=028d6a3 pytest difftest/ -m mutation   # 78 of 250 mutants diverge
DIFFTEST_PORT_REV=4308c46 pytest difftest/ -m mutation   #  5 of 250 mutants diverge
DIFFTEST_PORT_REV=39d8ff8 pytest difftest/ -m mutation   #  4 of 250 mutants diverge
```

The mutation counts are summed over the five base proofs, 50 mutants each. Of the 14 corpus cases
that diverge at `028d6a3`, 12 differ in the verdict or the verified records and 2 only in
`verify_byte_stream`. Of the 8 that diverge at `4308c46`, 7 differ only in `verify_byte_stream`,
the function #5 fixed, and one is the rollover proof. At `39d8ff8`, the last commit before the port
followed 0.6.11, the rollover proof is the one divergence: the port rejects it, 0.6.11 accepts it.
Its 4 diverging mutants are the same fix again: 3 are copies of the rollover proof with a bit
flipped somewhere the validator does not read, and the fourth turns the algorithm of an RRSig in
`bip353/03` into 9, which no key has, so 0.6.11 skips that signature as it would any other with no
matching key.

`.github/workflows/ci.yml` runs `tests/` on Python 3.10 to 3.15. Its separate `difftest` job runs
`difftest/` once, on Python 3.10, so the oracle is built and cached once per run.
