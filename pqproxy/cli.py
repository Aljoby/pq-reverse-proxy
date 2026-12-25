"""Command line: run | check | hash-token | init | backend"""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from . import __version__
from . import config as cfgmod


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pqproxy", description="Quantum-safe TLS 1.3 reverse proxy")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the proxy")
    r.add_argument("-c", "--config", default="config.json")
    r.add_argument("-w", "--workers", type=int)
    r.add_argument("--no-management", action="store_true")
    r.add_argument("--accept-post-handshake-strict", action="store_true",
                   help="allow Strict mode when only post-handshake enforcement is available (weaker; see docs)")
    c = sub.add_parser("check", help="validate a config and report runtime capabilities")
    c.add_argument("-c", "--config", default="config.json")
    sub.add_parser("hash-token", help="print the sha256 of a management token read from stdin/tty")
    i = sub.add_parser("init", help="write a default config.json")
    i.add_argument("-o", "--output", default="config.json")
    sub.add_parser("backend", help="run the demo legacy backend (see --help)", add_help=False)
    a, rest = ap.parse_known_args(argv)

    if a.cmd == "run":
        from .proxy import run
        run(a.config, a.workers, not a.no_management, a.accept_post_handshake_strict)
    elif a.cmd == "check":
        from .tls import runtime_capabilities, build_external_context, build_internal_context
        raw = cfgmod.load(a.config)
        cfg = cfgmod.resolve(raw, Path(a.config).resolve().parent)
        build_external_context(cfg)
        build_internal_context(cfg)
        print(json.dumps({"config": "valid", "runtime": runtime_capabilities(cfg)}, indent=2))
    elif a.cmd == "hash-token":
        tok = sys.stdin.readline().strip() if not sys.stdin.isatty() else getpass.getpass("token: ")
        print(cfgmod.hash_token(tok))
    elif a.cmd == "init":
        cfgmod.save_atomic(a.output, dict(cfgmod.DEFAULTS))
        print(f"wrote {a.output}")
    elif a.cmd == "backend":
        from .legacy_backend import main as bmain
        sys.argv = ["pqproxy-backend"] + rest
        bmain()


if __name__ == "__main__":
    main()
