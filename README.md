# tldr

[![License](https://img.shields.io/github/license/tweedge/tldr)](https://github.com/tweedge/tldr)
[![CI](https://github.com/tweedge/tldr/actions/workflows/ci.yml/badge.svg)](https://github.com/tweedge/tldr/actions/workflows/ci.yml)
[![hey i'm tweedge](https://chris.partridge.tech/images/badges/blog.svg)](https://chris.partridge.tech)
[![i do nerd stuff](https://chris.partridge.tech/images/badges/mastodon.svg)](https://cybersecurity.theater/@tweedge)
[![come say hi](https://chris.partridge.tech/images/badges/bluesky.svg)](https://bsky.app/profile/tweedge.net)

TLDR keeps a running history of the root zone and every TLD. It periodically attempts DNS zone transfers (AXFR) against the root nameservers and IANA's TLD list over direct TCP port 53, archives each successful transfer in a content-addressed zstd store, and sends Pushover alerts only for changes that matter: new zones, apex nameserver changes, or wholesale delegation churn. SOA serials, DNSSEC signature rotation, and similar noise never page. [ZONES.md](ZONES.md) lists the zones currently transferable, with record counts.

It is a Rust rewrite of [mandatoryprogrammer/TLDR](https://github.com/mandatoryprogrammer/TLDR)'s original Python `scan.py`, adding compression, deduplication, 30-day retention, and noise-filtered notifications. Zone walks are out of scope; this is classic AXFR only.

## Example

```sh
tldr --config config.toml --once --json
```

Runs one sweep and prints a JSON report of what transferred, what changed, and how many notifications went out.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/tweedge/tldr/main/scripts/install.sh | sh
```

Installs the latest release for Linux (amd64, arm64, arm, 386) to `/usr/local/bin` or `~/.local/bin`. Pin a version with `VERSION=v1.0.0`, choose a directory with `INSTALL_DIR=~/bin`. The script needs `curl` and `tar`. Release binaries link against glibc, so they run on any reasonably recent glibc Linux; the Docker image is the fully static musl build.

## Run

Grab the example [config.toml](config.toml), set `[archive] path` if `/data/archive` is not where you want the archive, then run one cycle:

```sh
tldr --config config.toml --once
```

TLDR needs an unfiltered path to TCP port 53 to transfer zones; many networks intercept it and answer `REFUSED`, which makes every transfer fail silently while discovery (DNS-over-HTTPS on 443) keeps working. See [deploy/README.md](deploy/README.md) for the detail.

## Watchdog

Because TLDR only pages on *changes*, a dead or quietly-broken instance would otherwise look like silence. To guard against failure, every completed cycle writes `heartbeat.json` beside the archive, and a `tldr --check-health` timer (every 30 min) sends a high-priority Pushover alert and exits 75 if the heartbeat is older than `[health] max_age` (default 3h). This catches crashes, hangs, and a network that starts filtering port 53. See `deploy/README.md`.

- `--once` (the default) runs one cycle and exits; `--daemon` runs continuously with `--interval-secs` between cycles (default 3600, minimum 60).
- `--dry-run` validates configuration and discovery without transferring; `--json` prints a machine-readable report.
- `--test-notification` sends one Pushover message; `--check-health` runs the dead-man's-switch check.
- In config: `[notify] enabled` (off by default) plus `app_token_env`/`user_token_env` name the Pushover credential variables (unset tokens log a warning and skip alerts while scanning continues), `[diff] notify_floor` sets the alert threshold (`none`/`low`/`medium`/`high`, default `high`), and `[archive] path`/`retention_days` control storage (30 days by default).

The first run against an empty archive establishes a baseline and sends no per-zone alerts.

## Staying alive

TLDR only pages on changes, so a dead instance looks like silence. Every completed cycle writes `heartbeat.json` beside the archive, and `tldr --check-health` (run by `deploy/tldr-health.timer` every 30 minutes) sends a high-priority Pushover alert when notifications are enabled and exits 75 if the heartbeat is missing or older than `[health] max_age` (default `3h`). `--max-age 90m` overrides it.

## More docs

- [config.toml](config.toml) - the full example config and its defaults
- [deploy/README.md](deploy/README.md) - systemd deployment, credentials, and the dead-man's switch in detail
- [AGENTS.md](AGENTS.md) - development, testing, release, and the port-53 gotcha
- [ZONES.md](ZONES.md) - the current list of transferable zones

## Credits

This was inspired by [mandatoryprogrammer/TLDR](https://github.com/mandatoryprogrammer/TLDR) and the works it inspired too: [monoidic/TLDR2](https://github.com/monoidic/TLDR2) and [flotwig/TLDR-2](https://github.com/flotwig/TLDR-2).

## License

MIT; see [LICENSE](LICENSE).
