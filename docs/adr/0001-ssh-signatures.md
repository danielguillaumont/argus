# ADR 0001: SSH signatures on top of the HMAC seal, via ssh-keygen

- Status: accepted
- Date: 2026-11-29
- Phase: 4 ("Root can't forge it")

## Context

argus has sealed every baseline with HMAC-SHA256 since 0.1. HMAC is symmetric: anyone who
can verify the seal can also forge it. On the watched host, `argus scan` needs the key to
verify, so the key has to be readable there, usually by root. Root is the attacker we care
most about.

Running scans from a separate machine against a mounted or copied tree does keep the key off
the box, but most people won't. Every competitor that still ships database signing
(Samhain's GnuPG mode, Tripwire's site key) relies on asymmetric crypto for the same reason.
AIDE dropped its signing support in 0.17.

## Decision

1. **Keep the HMAC seal** as the default. It needs no setup and still stops anyone without the
   key, including a web-shell user who isn't root.
2. **Add an optional SSH signature** (`baseline.json.sig`) made by `ssh-keygen -Y sign` with
   namespace `argus-baseline`. The watched host keeps only an allowed-signers file of public
   keys. `scan`, `watch`, `accept` and `verify` refuse a baseline whose signature is missing or
   doesn't verify, with exit 2, the same code as a broken HMAC seal.
3. **Shell out to ssh-keygen rather than implement signatures.** argus has zero runtime
   dependencies. Ed25519 verification isn't in the Python standard library, and writing it
   ourselves would be the first piece of hand-rolled crypto in the project. ssh-keygen 8.0+ is
   on every current Linux, macOS and Windows 10+ install, already trusted, and supports hardware
   keys (`ed25519-sk`) and passphrase prompts for free.
4. **Make re-signing explicit.** `accept` refuses to touch a signed baseline without
   `--sign-key`, because silently invalidating the signature would turn the next scan into a
   false tampering alarm. `init --force` without `--sign-key` removes the stale `.sig` and says
   so. `argus sign` signs an existing baseline on another machine, so the private key never has
   to visit the watched host.

## The other two Phase 4 pieces

- **Heartbeat (dead-man's switch).** An attacker who can't forge the baseline can still stop
  the scanner. `argus heartbeat --max-age 1h` fails when the newest `scan`/`watch`/`alive`
  journal entry is older than the limit. A quiet `watch` journals `alive` every 10 minutes so
  that "quiet" and "dead" look different. This maps to PCI DSS 4.0 10.7.2 (detect failures of
  critical security controls).
- **Witness.** The HMAC chain catches edits, insertions and deletions in the middle of the
  journal, but not entries cut off the end. `argus witness` prints `<count>:<mac>`. Once that
  string is stored somewhere the attacker can't reach (a ticket, a log pipeline,
  `--post` to an HTTP endpoint), `verify --witness` proves the journal still holds that
  prefix. Someone who rewrites the whole chain with the key is caught too, because entry
  `<count>` no longer has the witnessed MAC.

## Consequences

- Signed baselines need OpenSSH 8.0+ (2019). Without it, argus still works with HMAC only.
- Allowed-signers handling (principals, `namespaces=`, `valid-after`, revocation via `-r`)
  is OpenSSH's, so it matches what people already use for git commit signing.
- A signature only says the baseline is the one you approved. It can't stop root from
  changing files, but it does guarantee those changes show up, because they can't be absorbed
  into a re-signed baseline.

## Rejected

- **GnuPG:** heavier, and fewer hosts have it configured than have ssh-keygen.
- **Our own Ed25519 in pure Python:** slow, and a correctness risk in the one place that
  can't afford one.
- **minisign / signify:** good tools, but not installed by default anywhere.
