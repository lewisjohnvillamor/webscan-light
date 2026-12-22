# Changelog

All notable changes to this project are documented here.
This project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Full tool suite (20 tools): website scanner, recon (SSL/TLS, ports, network,
  subdomains, vhosts, URL fuzzer, Google dorks, DNS & email, cloud storage,
  typosquat, Attack Surface Monitor), vulnerability (takeover, API, dependency,
  web-misconfig, secrets) and gated active tools (XSS, SQLi, sniper).
- Web UI with tool launcher, inline reports, HTML/PDF/JSON/SARIF export,
  request logger, scan history, scheduled scans with new-finding alerts, and a
  one-click "monitor this domain" (ASM).
- Security grade (A–F) with SVG badge and an OWASP/PCI-DSS/ASVS compliance view.
- SQLite persistence, disk caches (NVD/EPSS/KEV, OSV, DNS), and recent-scan
  reuse to reduce load.
- Optional token auth, an SSRF scope guard, a scan-safety consent gate, and a
  request-politeness `--delay`/throttle.

- CSV export, `scan --authorized`, `WEBSCAN_ALLOWED_HOSTS`, and a weekly
  dependency audit in CI.

### Changed
- `webscan serve` generates a sign-in token when it listens beyond loopback and
  `WEBSCAN_TOKEN` is not set. This includes the Docker images; `WEBSCAN_NO_AUTH=1`
  opts out.
- The web UI refuses cross-site form posts and unknown `Host` names, and limits
  request sizes and queued scans.
- nuclei and page rendering are off in the web UI unless
  `WEBSCAN_ALLOW_UNGUARDED_ENGINES=1`, because the scope guard cannot check them.
- The website scan tries PUT, DELETE and CONNECT only with authorization.
- Unknown ids in `--only`/`--skip`, invalid port lists and unresolvable hosts are
  errors instead of empty, clean-looking reports.
- `update --kev` always downloads the catalog; `--offline` uses cached data of any age.
- Some finding titles changed, so scheduled scans may alert once after upgrading.

### Fixed
- Scans judge the address a site redirects to (http to https, apex to www), and
  active tools test forms there.
- SQL, command, template and header injection, XSS, takeover, URL fuzzer and
  virtual host detection: fewer false positives, and several missed cases found.
- Failed DNS lookups are reported as "Not performed" rather than as missing records.
- Expired and self-signed certificates are described; TLS 1.0/1.1 support is detected.
- Lockfile parsing (aliases, workspaces, Go `replace`, UTF-16) and upgrade advice
  that clears every advisory for a dependency.
- Page patterns that took quadratic time on hostile input.

### Notes
- Version-based and heuristic findings are indicative; verify before acting.
- Relicensed to AGPL-3.0-or-later.
