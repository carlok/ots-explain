# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions: [SemVer](https://semver.org/).

## [Unreleased]

### Added
- The page is live on GitHub Pages (https://carlok.github.io/ots-explain/), deployed by `pages.yml` from `dist/index.html` alone. Checked there on 2026-12-02: the CSP holds and the real proof in `vectors/real/` proves against both explorers.
- `AGENT.md`: setup, test and coverage commands, layout and agent conventions (coverage before commit, no secrets in repo, general public docs).

### Changed
- Dependencies, 2027-01-01: TypeScript 7.1.2, `@types/node` 26.6.12, `setup-node` 7.2.0, `upload-pages-artifact` 5.0.1, `action-gh-release` 3.1.1 (release job still untested until a tag), Playwright 1.66.1 with the `ci` image tag, `codeql-action` 4.39.7. Dependabot now groups the CodeQL actions, so `init` and `analyze` arrive in one pull request.
- Dependencies, 2026-12-02: esbuild 0.28.2 (`dist/` rebuilt; the Dependabot PR alone left `dist/` stale and failed the freshness check), `codeql-action` 4.39.5 for init and analyze together, Playwright 1.65.1, `@types/node` 26.6.11, and four workflow actions (`attest-build-provenance` 4.2.2, `action-gh-release` 3.0.4, `deploy-pages` 5.0.1, `configure-pages` 6.0.0; the release job only runs on a tag, so those two are untested until the next one). Merging the Playwright PR alone had left the `ci` image tag one version behind, so `./podman.sh test` could not find Chromium; the tag moved, and `test/test_pins.py` now fails a bump that changes one without the other.
- `SECURITY.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), `CONTRIBUTING.md`, and `README.md`: private security reporting via GitHub advisories; conduct enforcement contact in `CODE_OF_CONDUCT.md`.

### Fixed
- `LICENSE`: GitHub showed no licence for the repository. The file was not the canonical Apache-2.0 text (the appendix was cut down, and section 9 had slightly different wording in two places). It is now the canonical text, byte for byte; the copyright line stays in `NOTICE`.
- CodeQL's first scan of the public repository (3 alerts). `python/ots_stamp.py`: `http_call` handed any URL to `urllib`, which also opens `file:` and `ftp:`; it now refuses every scheme but http(s) (test added). `upgrade` and `watch` were already limited to an allow-list of calendars. The other two alerts were in `test/` (a mock explorer's path check and a browser-test assertion), which does not ship; `.github/codeql/codeql-config.yml` excludes it from the scan.
- `codeql.yml`: the analysis ran but its report failed with "Resource not accessible by integration" in a private repository; the workflow now has `actions: read`.
- CI, first run on GitHub: `docker build` looked for a `Dockerfile` (now `-f Containerfile`); the Python 3.9 job needs `ubuntu-24.04` because `ubuntu-latest` is 26.04, which has no 3.9; `test:conformance` and the extra fuzz step ran `unittest test.test_…`, which imports the standard library's own `test` package instead of this folder's (they now use `unittest discover`).
- Page, "This proof is still pending": the upgrade plan refused every real calendar ("not a calendar this page knows") because it required a 64-digit node, while real calendars hang the pending attestation on a 44-byte node (88 digits). SPEC 12.7 has no length condition and Python never had one. Found by pasting a real, freshly stamped proof. Browser smoke test: 3 new checks on the `two-calendars` vector (75 in all).
- `tools/e2e_real.sh`: the `wild` step runs only when `GH_TOKEN` is set and is reported as skipped otherwise, instead of failing with a 401.
- `tools/wild_diff.py`: GitHub's code search answers 401 without a token, so `./podman.sh wild` crashed with a traceback. It now reads `GH_TOKEN` (or `GITHUB_TOKEN`), sends it to api.github.com only, does not retry 401/403/404, and says what to set. `podman.sh wild` passes `GH_TOKEN` through. `test/test_wild_diff.py`: 5 tests.
- `podman.sh cli` ran as the image's uid 10001, which cannot read or write a folder you own ("Permission denied" on `stamp`, `verify`, `upgrade`). It now runs as you (`--userns=keep-id --user UID` for Podman, `--user UID:GID` for Docker). `podman.sh help` also printed code after the usage text; it now stops at `set -eu`.
- `Containerfile`, `test` target: it copied `web/build`, which the web stage never produces (the tests build it themselves), so `podman build --target test` failed. The line is gone.
- `podman.sh cli` passed `-it` unconditionally, so it failed without a terminal (an agent's shell, cron, a pipe). It now passes `-it` only when stdin is a terminal.
- Page, "Check a proof": pasting a file's hash did nothing visible and there was no button to start. There is now an "Explain" button (checking also runs on paste), a box for the proof as hex, and a line under the inputs that says what is missing or why a paste cannot be used (not hex, odd length, no .ots header, a hash where a proof belongs or the reverse). A bare hash is named by its length (64: SHA-256; 40: SHA-1 or RIPEMD-160) and offers "Stamp this hash", which opens Stamp with it filled in. Browser smoke test: 12 new checks.

### Changed
- Dependencies: TypeScript 7.0.2, `@types/node` 26, `actions/checkout` 7, `setup-python` 7.1, `setup-node` 7.1, `upload-pages-artifact` 5, `codeql-action` 4.39.3 (init and analyze together), Playwright 1.64.1. Playwright is pinned exactly (no `^`) and the `ci` image tag moved with it: Dependabot's caret bump alone would have left the image's Chromium one version behind the npm package. Full suite (94 Python, 150 node, 77 browser checks, 535 conformance cases) run in the rebuilt image.
- Page: the header now says what is original about the tool (one of two independent implementations of one spec, TypeScript and Python, byte-identical on every test proof; two explorers must agree for a green verdict). Browser smoke test: 2 checks (77 in all). Hero picture retaken.
- README, `docs/BACKLOG.md`, `docs/GOING-ONLINE.md`: the claims that real calendars, real explorers and Podman were never used are replaced by what the 2026-11-08 run showed, including that browsers can read a calendar's 200 answer but not its "not confirmed yet" 404 (no CORS header).
- Page redesign: paper and ink with rules instead of cards, the system serif for prose and the system monospace for hashes (still no web fonts), one accent kept for Bitcoin. The five steps sit on one spine, and step 3 now shows the chain at a glance: your digest, the digest each phase ends on (calendar's tree, Bitcoin transaction, block's merkle path) and the block it lands in. Light, dark, print and phone width.

### Added
- README hero picture `docs/hero.png`: the page proving the real stamp in `vectors/real/` against two public explorers. `./podman.sh hero` retakes it (`tools/screenshot.mjs`; needs the network).
- `vectors/real/`: a real stamp made on 2026-11-08 against the three public calendars, before and after alice added the Bitcoin path (block 975064, header time 2026-11-08 13:02 UTC), with `test/test_real_vector.py` and two more vectors in the conformance run.
- Static page `dist/index.html` (single file, strict CSP, light/dark, print, copyable text report, JSON download, permalinks).
- `python/verify_ots.py` (stdlib only, Python ≥ 3.9) and `python/ots_stamp.py` (stamp, upgrade, watch).
- Spec, JSON schema, 21 imported + 24 handcrafted vectors, conformance test (535 cases, JSON/text/permalink; 511 before the real vectors).
- Stamp and upgrade in the page (`web/src/core/stamp.ts`, written from SPEC section 12 alone), diffed against `ots_stamp.py` over real HTTP. The independent writer found that SPEC 12.7 skipped the 44-byte nodes real calendar proofs hang pending attestations on; fixed.
- REST API `python/ots_api.py` (verify, stamp, upgrade, permalinks; digests only, network off by default, allow-lists, optional token and CORS origin), OpenAPI 3.1 in `spec/openapi.json`, JS and Python clients in `clients/`, `api` container command, library bundle `dist/ots-explain-core.mjs`.
- `vectors/upgrade/` (7 upgrade cases, replayed in both languages), `tools/wild_diff.py` (differential test on real-world proofs from GitHub), `docs/BACKLOG.md`; workflow actions pinned to commit SHAs.
- `podman.sh` and a `ci` image target: test, build, serve, api, cli, live checks and repo creation without installing anything on the host.
- Containerfile (untested), cron and systemd examples, offline demo.
- `tools/e2e_real.sh`: one real end-to-end run in Podman (tests, images, a real stamp of a dummy file, the pending check, live explorer and wild checks), logging under the git-ignored `e2e/`.
