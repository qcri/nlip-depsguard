#!/usr/bin/env python3
"""
make_examples.py - the example NLIP messages quoted in docs/nlip-interface.md, made by the real code from recorded data.

    python docs/make_examples.py            write docs/examples/<name>.request.json and <name>.response.json
    python docs/make_examples.py --check    write nothing; exit 1 if the committed examples are not what the code makes now

Each example is a request message, handed to guard_server.GuardSession.execute() exactly as the HTTP binding would hand it
(serialised and parsed again), and the response message that comes back.  Registry, deps.dev and OSV answers are replayed
from fixtures/live (recorded on 4 Nov 2026) and the advisory data is the pinned snapshot, so there is no network and the
files are the same on every machine.  The one thing that varies, how long a decision took, is replaced by "<varies>".
"""
from __future__ import annotations

import asyncio
import json
import re
import sys
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

from nlip_sdk.nlip import NLIP_Factory, NLIP_Message                               # noqa: E402

from nlip_depsguard import guard_server                                                                # noqa: E402
from nlip_depsguard.guard import DepsDevOsvIntel, Guard, PyPIIntel                                # noqa: E402
from nlip_depsguard.nlip_clients import vet_message                                               # noqa: E402
from nlip_depsguard.replay import ReplayTransport                                                 # noqa: E402
from nlip_depsguard.snapshot import DEFAULT_DIR, Snapshot, SnapshotIntel                          # noqa: E402

FX = ROOT / "fixtures" / "live"
OUT = HERE / "examples"
UA = {"User-Agent": "nlip-depsguard-spike/0.2 (live_check)"}        # the recordings were made with this header


def text_request(text: str, include=("cyclonedx",)) -> NLIP_Message:
    msg = NLIP_Factory.create_text(text)
    if include:
        msg.add_json({"include": list(include)}, label="options")
    return msg


# name -> (backend, request).  "snapshot": pinned advisory snapshot + registry metadata; "depsdev": deps.dev + OSV.
EXAMPLES = {
    "requests-2.19.0-pinned": ("snapshot", lambda: vet_message("pypi", "requests", "2.19.0", include=["cyclonedx"])),
    "docker-compose-1.23.2-transitive": ("snapshot", lambda: vet_message("pypi", "docker-compose", "1.23.2", include=["cyclonedx"])),
    "made-up-name": ("snapshot", lambda: vet_message("pypi", "flask-superjson-utils-pro", include=["cyclonedx"])),
    "command-text": ("snapshot", lambda: text_request("pip install requests==2.19.0 && pip install -r requirements.txt")),
    "npm-lodash-4.17.15": ("depsdev", lambda: vet_message("npm", "lodash", "4.17.15", include=["cyclonedx"])),
}


def over_the_wire(msg: NLIP_Message) -> NLIP_Message:
    return NLIP_Message.model_validate(json.loads(json.dumps(msg.to_dict())))


def steady(obj):
    """Timings differ from run to run: say so instead of printing one machine's numbers."""
    if isinstance(obj, dict):
        return {k: ({"total": "<varies>"} if k == "timing_ms" else steady(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [steady(x) for x in obj]
    if isinstance(obj, str):
        return re.sub(r"\b\d+(?:\.\d+)? ms\b", "<varies> ms", obj)
    return obj


async def make() -> dict:
    snap = Snapshot.load(DEFAULT_DIR)
    files = {}
    async with httpx.AsyncClient(transport=ReplayTransport(FX / "pypi"), headers=UA, follow_redirects=True) as c_py, \
            httpx.AsyncClient(transport=ReplayTransport(FX / "depsdev_osv"), headers=UA, follow_redirects=True) as c_dd:
        for name, (backend, build) in EXAMPLES.items():
            app = guard_server.GuardApplication(backend)
            popular = {"popular": app.popular}                      # the list the service itself loaded
            app.guard = Guard(SnapshotIntel(c_py, snap), **popular) if backend == "snapshot" else \
                Guard(DepsDevOsvIntel(c_dd, registry=PyPIIntel(c_py)), **popular)
            request = over_the_wire(build())
            response = await guard_server.GuardSession(app).execute(request)
            for kind, msg in (("request", request), ("response", response)):
                files[f"{name}.{kind}.json"] = json.dumps(steady(msg.to_dict()), indent=2, ensure_ascii=False) + "\n"
    return files


def main(argv: list) -> int:
    if not (FX / "live_check_report.json").exists():
        print("fixtures/live is missing: the examples need the recorded answers")
        return 1
    files = asyncio.run(make())
    if "--check" in argv:
        bad = [n for n, text in files.items() if not (OUT / n).exists() or (OUT / n).read_text() != text]
        extra = sorted(p.name for p in OUT.glob("*.json") if p.name not in files) if OUT.exists() else []
        print(f"{len(files)} example files: " + ("identical to the committed ones" if not bad and not extra else
              f"DIFFER ({bad + extra}); python docs/make_examples.py rewrites them"))
        return 0 if not bad and not extra else 1
    OUT.mkdir(parents=True, exist_ok=True)
    for n, text in files.items():
        (OUT / n).write_text(text)
    print(f"wrote {len(files)} files to docs/examples/: " + ", ".join(sorted(files)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
