"""
VeriLink AI: measure how fast the scanner is (NFR-01: 95% of scans within 2 seconds).

Run from the project folder:   python -m scripts.benchmark

It loads the real model from ml/models (checked by SHA-256 as usual), uses a throw-away
in-memory database and never opens any of the links: it only reads their text.
"""

from __future__ import annotations

import statistics
import sys
import time

from app import create_app
from app.config import testing_config
from app.extensions import db
from app.scanner.engine import analyse

LINKS = [
    "https://www.google.com", "https://en.wikipedia.org/wiki/Phishing", "https://github.com/pallets/flask",
    "https://www.daraz.pk/deals", "https://www.bbc.co.uk/news", "https://docs.python.org/3/library/csv.html",
    "http://paypal-login-verify.secure-account.xyz/update", "http://203.0.113.9/account/login",
    "http://apple-id-verify.top/login?session=8f2a", "https://bit.ly/3xYz12",
    "http://secure-hbl-update.online/verify?id=99", "http://login-microsoftonline.support-help.info/signin",
    "https://drive.google.com/file/d/1AbC/view", "http://xn--pypal-4ve.com/signin",
    "http://amazon-prize-claim.win/claim?user=1", "https://www.iqra.edu.pk/",
]
TARGET_MS = 2000


def main(rounds: int = 20) -> int:
    app = create_app({**testing_config("sqlite://"), "TESTING": False})
    with app.app_context():
        db.create_all()
        started = time.perf_counter()
        analyse(LINKS[0])                                   # first scan also loads and checks the model
        load_ms = (time.perf_counter() - started) * 1000
        timings = []
        for _ in range(rounds):
            for link in LINKS:
                started = time.perf_counter()
                analyse(link)
                timings.append((time.perf_counter() - started) * 1000)
    timings.sort()
    p95 = timings[int(len(timings) * 0.95) - 1]
    print(f"Scans timed      : {len(timings)}")
    print(f"Model load       : {load_ms:.0f} ms (once per server process)")
    print(f"Median scan      : {statistics.median(timings):.1f} ms")
    print(f"95th percentile  : {p95:.1f} ms")
    print(f"Slowest scan     : {timings[-1]:.1f} ms")
    try:
        import resource  # Linux and macOS only
        print(f"Peak memory      : {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024:.0f} MB")
    except ImportError:
        pass
    passed = p95 < TARGET_MS
    print(f"Result           : {'PASS' if passed else 'FAIL'} (target: 95% of scans under {TARGET_MS} ms)")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
