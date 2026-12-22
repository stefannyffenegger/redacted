# redacted

A small, browser-only tool for redacting logs and config files before you share them.
Paste text or drop a file. Sensitive values are replaced with consistent placeholders,
and you can review every change side by side before downloading `name.redacted.ext`.

**Nothing leaves your machine.** There's no server, no dependencies, and nothing to build before using it.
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

### Kubernetes

`k8s/` holds a kustomize setup: Namespace (Pod Security `restricted`), Deployment (2 replicas,
non-root, read-only root filesystem, all capabilities dropped), Service, PodDisruptionBudget,
a NetworkPolicy with no egress, and an Ingress. Push the image to a registry, set the image
in `k8s/kustomization.yaml` and the host in `k8s/ingress.yaml`, then:

```sh
kubectl apply -k k8s/
```

### Command line

The page's **Command line** button offers the tool as a single file, `redacted-cli.js`, with a short how-to: download it and run `node redacted-cli.js --help`. From a clone, use `bin/redacted.js`.

It uses the same detectors and engine as the page, but streams the input, so files of any size work. It needs Node 18.3 or newer and has no dependencies. Like the page, it never touches the network.

```sh
node bin/redacted.js app.log > app.redacted.log        # or: npm install -g .  then  redacted app.log
redacted -O app.log                                     # writes app.redacted.log next to it
kubectl logs deploy/api | redacted -t acme:ORG > api.redacted.log
redacted -p redacted-profile.json -m app.mapping.json app.log -o app.redacted.log
redacted restore -m app.mapping.json reply.txt          # put the original values back
redacted --list-rules                                   # detector ids for -e / -d
```

- `-p` takes the profile exported from the page (**Profile > Export**). `--term`, `--allow`, `-e` and `-d` add to it, and flags win.
- `-m` writes the mapping in the page's JSON or CSV format (chosen by extension) with permissions `0600`. It contains the original values, so keep it private.
- With propagation on (the default), the input is read twice. When the input comes from stdin, it's first copied to a private temporary file, which is deleted afterwards. `--no-propagate` needs only one pass and no copy.
- A summary goes to stderr, plus progress when stderr is a terminal. `-q` turns both off. Exit status is 0 on success, 1 on errors and 2 on bad usage.
- Large files are split across worker threads (`-j N`, default: CPU cores − 1, at most 4). The output is identical for any number of threads. On a 4-core laptop, a 1.2 GB log takes about 2 minutes with 4 threads (1.8 GB of memory), against about 4.5 minutes on one thread (500 MB). Machines with more physical cores should scale further. Restoring takes about 30 seconds.
- Each thread holds its own copy of the remembered values (roughly 300 MB per quarter million distinct values), so use a lower `-j` if memory is tight.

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

CLI tests: `npm test` (or `node --test tests/cli.test.js`).

`samples/` contains example files to try (nginx log, sshd_config, Kubernetes manifest, app log).

## Layout

| File | Purpose |
|------|---------|
| `js/rules.js` | detector definitions |
| `js/redactor.js` | engine: match → resolve overlaps → allowlist → propagate → number placeholders; `restore()` and mapping parsing (no DOM) |
| `js/render.js` | side-by-side HTML renderer: compact spans, line index, rows for any window of lines (no DOM) |
| `js/stream.js` | streaming engine: redacts text fed in chunks of any size, in overlapping windows, in two passes; same output as `redact()`. Windows can be computed by workers in any order (`coordinator`, `windowWorker`) (no DOM) |
| `js/worker.js` | runs redaction and restore off the main thread |
| `js/app.js` | UI wiring, windowed grid |
| `bin/redacted.js` | command-line tool (Node), streams through `js/stream.js` |
| `scripts/build-cli.js` | puts the CLI and engine into one file, `download/redacted-cli.js`, which the page links to. Run `npm run build` after changing `bin/` or `js/` and commit the result; a test fails when it's out of date |
| `Dockerfile`, `docker/nginx.conf` | optional static container |

## Limitations and ideas

- Detection is pattern-based. Plain words (bare short hostnames, usernames like `alice`) are only caught via propagation or terms. Always review before sharing.
- Version strings such as `1.2.3.4` look like IPv4 addresses and will be redacted.
- The page holds the whole file in memory as one string, so it tops out at a few hundred MB (Chrome's string limit is about 512 MB). `js/stream.js` has no such limit, but the page doesn't use it yet.
- The engine runs at about 4–6 MB/s on one core (150 MB takes about 30 s). For multi-GB files, the CLI is the better fit.
- Streaming keeps every unique value in memory (roughly 100–200 bytes each), so memory grows with the number of distinct values, not with file size.
- Ideas:
  - keep placeholder numbering consistent across several files in one session
  - batch redaction of multiple files into a zip
  - the same worker split in the page (step 3: multi-GB in the browser)
