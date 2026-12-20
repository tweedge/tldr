# tldr

[![License](https://img.shields.io/github/license/tweedge/tldr)](https://github.com/tweedge/tldr)
[![CI](https://github.com/tweedge/tldr/actions/workflows/ci.yml/badge.svg)](https://github.com/tweedge/tldr/actions/workflows/ci.yml)
[![hey i'm tweedge](https://chris.partridge.tech/images/badges/blog.svg)](https://chris.partridge.tech)
[![i do nerd stuff](https://chris.partridge.tech/images/badges/mastodon.svg)](https://cybersecurity.theater/@tweedge)
[![come say hi](https://chris.partridge.tech/images/badges/bluesky.svg)](https://bsky.app/profile/tweedge.net)

*A continuously updated historical DNS zone-transfer archive.*

TLDR periodically attempts [DNS zone transfers (AXFR)](https://en.wikipedia.org/wiki/DNS_zone_transfer) against the [root nameservers](https://en.wikipedia.org/wiki/Root_name_server) and every TLD, archives the resulting zones, and alerts on *significant* changes. It is a Rust rewrite of the original Python `scan.py`, adding compression, deduplication, 30-day retention, and noise-filtered Pushover notifications.

This is classic TLDR AXFR only; zone walks are intentionally out of scope.

## What it does

- **Discovers** the current TLD list from IANA and resolves authoritative nameservers with DNS-over-HTTPS.
- **Transfers** each root/TLD zone over direct TCP port 53. TLDR must run on a network with an unfiltered port 53 (see Deployment).
- **Archives** every successful transfer into a content-addressed, zstd-compressed store with a JSON manifest and per-day summaries. Identical zones deduplicate to a single blob; 30 days are retained by default.
- **Diffs** each zone against its previous snapshot semantically — ignoring SOA serials, DNSSEC signature rotation, NSEC re-derivation, and TTL wobble — and rates the change `none`/`low`/`medium`/`high`.
- **Notifies** via Pushover for changes at or above a configurable floor (default: `high`, i.e. new zones, apex nameserver changes, and mass delegation churn).

## Architecture

```
src/                  tldr binary: CLI, config, scan orchestration, notifications
crates/tldr-core/     library: zone model, AXFR client, archive, diff, discovery
```

Key design choices:

- **hickory-proto** for DNS wire encoding/decoding and record types.
- **hickory-resolver** with DoH for all discovery (never port 53).
- A hand-rolled AXFR client over direct TCP, since AXFR framing and multi-message reassembly are simple and avoid a heavier dependency.
- **zstd** content-addressed blobs + SHA-256, so re-transfers of unchanged zones cost nothing on disk.
- **pushover-rs** for notifications, checking the response body (a 200 can still carry a rejection) and chunking long change lists under the message limit.
- A **heartbeat + `--check-health`** timer as a dead-man's switch, so an instance that stops working alerts rather than going quiet.

## Configuration

See `config.toml`. The important knobs:

```toml
[archive]
path = "/data/archive"
retention_days = 30

[scan]
concurrency = 12
timeout_secs = 20
max_servers_per_zone = 6

[diff]
notify_floor = "high"                # none | low | medium | high

[notify]
enabled = true
# credentials are read from the environment:
#   PUSHOVER_APP_TOKEN, PUSHOVER_USER_TOKEN
```

## Install

No Rust toolchain needed — grab a prebuilt static binary:

```sh
curl -fsSL https://raw.githubusercontent.com/tweedge/tldr/main/scripts/install.sh | sh
```

The script detects Linux/musl-compatible arch (amd64, arm64, arm, 386), downloads
the matching release from GitHub, and installs it to `/usr/local/bin` (or
`~/.local/bin`). Pin a version with `VERSION=v1.0.0`, choose a directory with
`INSTALL_DIR=~/bin`. Or download `tldr_linux_<arch>.tar.gz` and its `SHA256SUMS`
directly from the [releases page](https://github.com/tweedge/tldr/releases). The
binaries are statically linked (musl), so they run on any Linux.

## Usage

```sh
tldr --config config.toml --once            # one cycle
tldr --config config.toml --daemon          # hourly (default)
tldr --config config.toml --dry-run         # discovery only
tldr --config config.toml --once --json     # machine-readable report
tldr --config config.toml --test-notification  # send one Pushover test
tldr --config config.toml --check-health    # dead-man's-switch check
```

`--daemon` runs in the foreground; `--interval-secs` overrides the default 3600.

## Watchdog: will it tell me if it stops?

Yes. Because TLDR only pages on *changes*, a dead or quietly-broken instance would otherwise look like silence. Every completed cycle writes `heartbeat.json` beside the archive, and a `tldr --check-health` timer (every 30 min) sends a high-priority Pushover alert and exits 75 if the heartbeat is older than `[health] max_age` (default 3h). This catches crashes, hangs, and a network that starts filtering port 53. See `deploy/README.md`.

## Deployment

TLDR must run somewhere with a **clean, unfiltered path to port 53**; filtered networks silently break AXFR. The current target is `cybersecurity.theater` (aarch64, native build, systemd user service); see `deploy/README.md`.

A `Dockerfile` and `compose.yaml` are provided for hosts that prefer containers. The image is **scratch-based**: it contains only the statically linked `tldr` binary (no shell, no libc, nothing to patch), since TLS trust comes from `webpki-roots` compiled into the binary. The archive lives under the mounted `/data` directory and is append-only except for retention pruning.

## Releasing

Tag and push; CI builds the static binaries and publishes the GitHub release,
and the Docker image publishes to GHCR:

```sh
git tag v1.0.0 && git push origin v1.0.0
```

Suffixed tags (`v1.0.1-beta`, `-rc`, `-alpha`) publish as prereleases.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
```

See `AGENTS.md` for environment gotchas (port 53 interception is the big one) and the noise policy.

## Credits

Originally a fork of [mandatoryprogrammer/TLDR](https://github.com/mandatoryprogrammer/TLDR) by way of [tweedge/tldr](https://github.com/tweedge/tldr). See also [monoidic/TLDR2](https://github.com/monoidic/TLDR2) and [flotwig/TLDR-2](https://github.com/flotwig/TLDR-2) for prior art.

## License

MIT; see [LICENSE](LICENSE).
