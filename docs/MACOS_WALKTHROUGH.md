# macOS walkthrough (as used for the paper)

This is the procedure followed on the paper's testbed. It includes every problem we met and its fix.

**Testbed:** Apple MacBook Pro, **M4 Max** (12 performance + 4 efficiency cores), 64 GB, macOS 15.6.

**Software:**
- Homebrew OpenSSL 3.6.4 (CLI) and Homebrew curl 8.22.0 (linked to OpenSSL 3.6.4)
- `uv`-managed CPython 3.15.0rc2 with bundled OpenSSL 3.5.8
- `uv`-managed CPython 3.13 with bundled OpenSSL 3.5.8, for the inference test

---

## 1. Tools

```bash
setopt interactivecomments                       # see Pitfall A
echo 'setopt interactivecomments' >> ~/.zshrc
brew install uv openssl@3 curl
brew --version; uv --version
"$(brew --prefix openssl@3)/bin/openssl" version  # must be >= 3.5
"$(brew --prefix curl)/bin/curl" --version | head -1   # should mention OpenSSL/3.x
```

## 2. Python environment

```bash
cd pq-reverse-proxy
uv python install 3.15 3.13
uv venv -p 3.15 .venv
source .venv/bin/activate
uv pip install pytest psutil
python -c "import ssl,sys; print(sys.version); print(ssl.OPENSSL_VERSION); print('group API:', hasattr(ssl.SSLSocket,'group'))"
```

Expected: `3.15.x`, `OpenSSL 3.5.x`, `group API: True`.

`uv` downloads a self-contained Python into `~/.local/share/uv/python/` and does not touch any other Python on the Mac. Python 3.15 is the first release with `SSLSocket.group()` and `SSLContext.set_groups()`, which the proxy needs for authoritative detection and in-handshake Strict enforcement.

## 3. Certificates and tests

```bash
export OPENSSL="$(brew --prefix openssl@3)/bin/openssl"
bash scripts/gen_certs.sh lab/certs                # 9 algorithm folders + legacy PKI
export PQPROXY_PY313="$(uv python find 3.13)"      # see Pitfall B
echo 'export PQPROXY_PY313="$(uv python find 3.13)"' >> ~/.zshrc
python -m pytest -q tests | tee results/tests.txt  # -> 41 passed
```

`lab/` contains private keys and is excluded from Git by `.gitignore`.

## 4. Run the proxy (three Terminal windows)

Every window starts with:

```bash
cd /path/to/pq-reverse-proxy          # quote the path if it contains spaces
source .venv/bin/activate
```

**Terminal 1 — demo legacy backend:**
```bash
python -m pqproxy backend --cert lab/certs/legacy/backend.crt --key lab/certs/legacy/backend.key
```

**Terminal 2 — proxy:**
```bash
TOKEN=$(openssl rand -hex 24); echo "token: $TOKEN"
HASH=$(printf %s "$TOKEN" | python -m pqproxy hash-token)
sed "s/\"token_sha256\": null/\"token_sha256\": \"$HASH\"/" config.local-demo.json > config.json
python -m pqproxy check -c config.json
python -m pqproxy run -c config.json
```

**Terminal 3 — tests:**
```bash
export OPENSSL="$(brew --prefix openssl@3)/bin/openssl"
CURL="$(brew --prefix curl)/bin/curl"
TOKEN=<token printed in Terminal 2>      # no angle brackets, see Pitfall C
$CURL -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/status
```

Then work through the manual-test table in the main README. The web UI is at `http://127.0.0.1:8080`; paste the token and click **Connect**.

What we observed on the M4 Max:
- **PQC client:** `X25519MLKEM768` with ML-DSA-44 authentication and `Verification: OK`.
- **Classical client:** `X25519`, logged as `degraded`.
- **Classical key share only:** upgraded to `X25519MLKEM768` via HelloRetryRequest.
- **TLS 1.2 client:** admitted in Permissive mode.
- **Restricted signature algorithms:** a client accepting only ECDSA received the ECDSA certificate.
- **Forwarding:** a forged `X-PQC-Status` header was replaced with the true status.
- **Management:** unauthenticated requests got `unauthorized`. Switching to Strict took effect without a restart, after which classical and TLS 1.2 clients were refused in the handshake while PQC clients were still admitted.
- **Validation:** configuring the obsolete Kyber draft was rejected.
- **Metrics after 17 sessions:** 12 `full_pqc`, 3 `degraded`, 2 `rejected`.
- **Audit log:** recorded the failed logins, the mode change and the rejected change.
- **Chrome 150 (macOS):** offered `X25519MLKEM768, x25519, secp256r1, secp384r1` and ML-DSA signature schemes in a 1,789 B ClientHello. It negotiated `X25519MLKEM768` and was served the ML-DSA-44 certificate. Its first attempts ended with `certificate_unknown` until the test CA warning was accepted.

To identify a browser, open `https://localhost:8443/echo`. The page shows the backend's echo, including the browser's `User-Agent`. Then run:

```bash
tail -n 1 logs/sessions.jsonl | python -c "import sys,json; r=json.loads(sys.stdin.read()); print({k:r.get(k) for k in ('clienthello_bytes','offered_groups','group','server_sigalg','client_pqc_sigalgs','pqc_status')})"
```

## 5. Benchmarks

Stop the servers in Terminals 1 and 2 (Ctrl-C) first. Then, in Terminal 3:

```bash
ulimit -n 4096
caffeinate -i bash -c 'PY=.venv/bin/python OPENSSL="$OPENSSL" bash scripts/run_all.sh'
```

Before and during the run:
- Plug in the charger, close other apps and leave the Mac alone.
- `caffeinate -i` prevents sleep.

The run takes about 30 minutes and produces `results/`. Zip it for sharing:

```bash
zip -r results_mac.zip results logs
```

Record the system description for the paper:

```bash
sysctl -n machdep.cpu.brand_string; sysctl -n hw.memsize
sysctl -n hw.perflevel0.physicalcpu hw.perflevel1.physicalcpu; sw_vers
python -c "import ssl,sys;print(sys.version, ssl.OPENSSL_VERSION)"; $OPENSSL version
```

---

## Pitfalls we hit, and their fixes

| | Symptom | Cause | Fix |
|---|---|---|---|
| A | `zsh: command not found: openssl@3` when pasting a block with `# comments` | zsh does not treat `#` as a comment in interactive shells | `setopt interactivecomments` (and add it to `~/.zshrc`) |
| B | 1 test fails: `test_inferred_detection_agrees_with_native`, "port 8443 not listening" | `python3.13` on PATH was the python.org build with **OpenSSL 3.0.18** (no ML-KEM), so the proxy correctly refused to start | `uv python install 3.13` and `export PQPROXY_PY313="$(uv python find 3.13)"`; the test now skips unsuitable interpreters |
| C | `zsh: parse error near '\n'` | the placeholder `<paste the token>` was typed literally; `<` and `>` are redirections | `TOKEN=abc123...` with no brackets or quotes |
| D | Management API returns `{"error": "unauthorized"}` with the right token | a new token was generated but the proxy was still running with the old hash (the hash is read at start-up) | compare `printf %s "$TOKEN" \| python -m pqproxy hash-token` with `grep token_sha256 config.json`; update the config and restart the proxy |
| E | `KeyError: 'TOKEN'` in a Python helper | shell variable not exported | `export TOKEN` |
| F | `uv run ... make_figures.py` printed "Removed virtual environment at: .venv" | in a folder with `pyproject.toml`, `uv run` manages the project's `.venv` | always use `uv run --no-project ...`; if it happened, recreate the 3.15 venv (section 2) |
| G | `No module named matplotlib` at the end of `run_all.sh` | matplotlib is not installed in the 3.15 venv | `run_all.sh` now falls back to `uv run --no-project` automatically |
| H | Benchmark cannot bind port 9443 | the manual backend from section 4 is still running | Ctrl-C the manual backend and proxy before benchmarking |
| I | `verify error: unable to get local issuer certificate` in `s_client` | the test CA was not passed | add `-CAfile lab/certs/<alg>/ca.crt -servername localhost` (harmless otherwise) |
| J | `Peer Temp Key: X25519` instead of `Negotiated TLS1.3 group:` | that is how OpenSSL prints classical groups | expected for classical clients |
