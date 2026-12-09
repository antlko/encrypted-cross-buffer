# ADR-012 Self-update: `ecb update` from GitHub Releases

Status: accepted · 2026-12-08 (user: "update ecb by a command, and document how to update")

**Context.** Users install `ecb` from a release archive on several computers and had to repeat the
download block by hand for each upgrade.

**Decision**
- `ecb update` (package `internal/selfupdate`) reads the latest release of `antlko/encrypted-cross-buffer`
  from the GitHub API (`--check` only reports, `--version vX.Y.Z` pins a tag, downgrades allowed with a notice).
- Tags must match `^v\d+\.\d+\.\d+$`. Asset names are built from tag + GOOS/GOARCH, never taken from the
  release listing. Only https on github.com, api.github.com and `*.githubusercontent.com`; redirects are re-checked.
  Standard proxy env vars are honoured. There is no flag to choose another host.
- `SHA256SUMS` (<= 1 MiB) is fetched first; the archive is streamed to a temp file with a 64 MiB cap while
  hashing; mismatch or missing line aborts.
- Exactly one entry (`ecb_<tag>_<os>_<arch>/ecb[.exe]`) is extracted by exact name; non-regular entries are
  rejected, names are never joined into paths, size capped at 64 MiB.
- The new binary is written next to the running one, must print `ecb <tag>` for `version`, then replaces it with
  an atomic rename (Windows: rename the old one to `.old` first). Not writable: print the fix, never escalate.
- Source builds (`dev`) are refused unless `--version`/`--force`. Running daemons are never restarted; config,
  keystore and relay are untouched.

**Alternatives considered**
- *No self-update* (manual download block): works, but error-prone across many devices.
- *Package managers* (brew, apt, winget): better long term, need maintained packaging and repos; not now.
- *Signed releases* (minisign/cosign/age signature verified by an embedded key): the right fix for the limit
  below; future work, needs key management and a CI change.

**Consequences**
- `SHA256SUMS` comes from the same release as the archive, so it catches corrupt/partial/wrong downloads but is
  **not a signature**: a compromised GitHub account or release defeats it. Documented in the README and `ecb update --help`.
- Invariant 7 holds (stdlib only). Invariant 6 holds: nothing but versions, URLs and paths is printed.
- Unauthenticated GitHub API limit (60 requests/hour per IP) can make `ecb update` fail temporarily.
