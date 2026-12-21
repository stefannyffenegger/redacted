# redacted

A small, browser-only tool for redacting logs and config files before you share them.
Paste text or drop a file. Sensitive values are replaced with consistent placeholders,
and you can review every change side by side before downloading `name.redacted.ext`.

**Nothing leaves your machine.** There's no server, no build step and no dependencies.
A strict Content-Security-Policy blocks all network connections.

## Run

Open `index.html` in a browser (double-clicking it works), or serve the folder:

```sh
python3 -m http.server 8000   # then open http://localhost:8000
```

`index.html#sample` loads a demo document.

### Container

If you'd rather run it in a container, the image is a plain nginx serving the static files
(unprivileged, port 8080, with the CSP also sent as a header). Redaction still happens
entirely in your browser; the server never receives your text.

```sh
docker build -t redacted .
docker run --rm -p 8080:8080 redacted   # then open http://localhost:8080
```

With podman, use `podman build --format docker -t redacted .` to keep the `HEALTHCHECK`.

## Features

- **Auto-detection**, each detector can be toggled:
  - **Network:** IPv4 (incl. CIDR), IPv6, MAC addresses, hostnames/FQDNs, `host=` / `server:` / `HostName` values
  - **Identity:** emails, usernames in home paths
  - **Secrets:**
    - `password=` / `secret:` / `token=` / `api_key` values
    - `Authorization: Bearer/Basic` values, JWTs
    - AWS keys; GitHub, Stripe, Slack, Google and GitLab tokens
    - credentials in URLs (`user:pass@`)
    - Kubernetes `env` secrets
    - PEM private keys
  - **Other:** UUIDs, Luhn-checked card numbers. Optional, off by default: high-entropy strings and hex hashes.
- **Consistent placeholders.** The same value always gets the same placeholder (`10.0.0.5 → <IP_1>`), so related log lines stay readable. The format is configurable (`<{TYPE}_{N}>`, `[{TYPE}-{N}]`, …).
- **Propagation.** Once a value is detected, every other occurrence is redacted too, e.g. a password that also appears in an error message. The short name `web01` is also redacted when `web01.corp.local` was found.
- **Side-by-side view.** Original and redacted text are aligned line by line. Hover a highlight to see its counterpart; click it for details or to stop redacting that value.
- **Manual control:**
  - Select text and click **Redact selection** to redact it everywhere.
  - Add literal **terms** (customer or company names).
  - Add **custom regex patterns**. A named group `(?<v>…)` redacts only part of a match.
  - Edit the **allowlist**, which supports `*` wildcards.
- **Export:**
  - **Download** (Ctrl+S) saves `app.log → app.redacted.log`; pasted text saves as `snippet.redacted.txt`.
  - **Copy** puts the redacted text on the clipboard.
  - **Mapping export** (JSON/CSV) lets you translate placeholders back. It contains the original values, so keep it private.
- **Restore.** The **Restore** tab reverses a redaction: paste redacted text (or a reply that mentions `<HOST_3>`), or open a redacted file, and it puts the original values back.
  - It uses the mapping of the current document, or a loaded `.mapping.json` / `.mapping.csv` export. Dropping a mapping file on the tab loads it.
  - Placeholders that aren't in the mapping (e.g. from a different file) are listed.
  - Download saves `app.redacted.log → app.restored.log`. Restored text and loaded mappings are kept in memory only.
- **Profiles.** Settings are kept in the browser's localStorage. Export or import them as JSON to share rules with a team. Document content is never stored.
- **Large files.** Files of a few hundred MB work:
  - Redaction runs in a Web Worker, so the page stays responsive. The status bar shows progress and a **Cancel** button.
  - The side-by-side view only renders the rows on screen. Lines longer than 4,000 characters are cut there, but not in the download.
  - Text over 5 MB isn't put into the text boxes. Review it in **Side by side** and use **Download** or **Copy**.
  - Chrome doesn't allow workers on a page opened from disk (`file://`), so there the work runs on the main thread and the page freezes until it's done. Serve the folder (see [Run](#run)) for large files.
- Light and dark theme.

## Tests

Open `tests/tests.html` in a browser, or run it headless:

```sh
google-chrome --headless --dump-dom "file://$PWD/tests/tests.html" | grep -o 'id="summary"[^<]*'
```

`samples/` contains example files to try (nginx log, sshd_config, Kubernetes manifest, app log).

## Layout

| File | Purpose |
|------|---------|
| `js/rules.js` | detector definitions |
| `js/redactor.js` | engine: match → resolve overlaps → allowlist → propagate → number placeholders; `restore()` and mapping parsing (no DOM) |
| `js/render.js` | side-by-side HTML renderer: compact spans, line index, rows for any window of lines (no DOM) |
| `js/stream.js` | streaming engine: redacts text fed in chunks of any size, in overlapping windows, in two passes; same output as `redact()` (no DOM) |
| `js/worker.js` | runs redaction and restore off the main thread |
| `js/app.js` | UI wiring, windowed grid |
| `Dockerfile`, `docker/nginx.conf` | optional static container |

## Limitations and ideas

- Detection is pattern-based. Plain words (bare short hostnames, usernames like `alice`) are only caught via propagation or terms. Always review before sharing.
- Version strings such as `1.2.3.4` look like IPv4 addresses and will be redacted.
- The page holds the whole file in memory as one string, so it tops out at a few hundred MB (Chrome's string limit is about 512 MB). `js/stream.js` has no such limit, but the page doesn't use it yet.
- The engine runs at about 4–6 MB/s on one core (150 MB takes about 30 s).
- Streaming keeps every unique value in memory (roughly 100–200 bytes each), so memory grows with the number of distinct values, not with file size.
- Ideas:
  - keep placeholder numbering consistent across several files in one session
  - batch redaction of multiple files into a zip
  - a Python CLI that shares the rule definitions
