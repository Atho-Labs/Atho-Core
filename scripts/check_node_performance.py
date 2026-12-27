#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Atho contributors
"""Bounded, read-only API latency and synchronization check for a running node."""

import argparse
import json
import statistics
import time
import urllib.error
import urllib.request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8080/api/v1")
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=5)
    parser.add_argument("--max-latency-ms", type=float, default=1000)
    parser.add_argument("--require-synced", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.samples <= 20 or not 0 < args.timeout <= 30:
        parser.error("samples must be 1..20 and timeout must be 0..30 seconds")
    if args.max_latency_ms <= 0:
        parser.error("max-latency-ms must be positive")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    results = {}
    ready = True
    for route in ("health", "status", "metrics", "peers/summary"):
        times, errors, observations = [], [], []
        for _ in range(args.samples):
            started = time.monotonic()
            try:
                with opener.open(f"{args.url.rstrip('/')}/{route}", timeout=args.timeout) as reply:
                    raw = reply.read(2 * 1024 * 1024 + 1)
                    if len(raw) > 2 * 1024 * 1024:
                        raise ValueError("response exceeds check limit")
                    body = json.loads(raw)
                if body.get("success") is not True:
                    raise ValueError("API response did not report success")
                data = body.get("data", {})
                if route in ("health", "status"):
                    observations.append({key: data.get(key) for key in (
                        "chain_height", "sync_best_height", "chain_synced",
                        "headers_synced", "validation_lag_blocks", "peer_count",
                    )})
                    ready &= data.get("chain_synced") is True and data.get("running") is True
            except (OSError, ValueError, urllib.error.URLError) as error:
                errors.append(str(error))
                if route in ("health", "status"):
                    ready = False
            times.append(round((time.monotonic() - started) * 1000, 3))
        results[route] = {"latency_ms": times, "median_ms": statistics.median(times),
                          "max_ms": max(times), "errors": errors}
        if observations:
            results[route]["observations"] = observations
    passed = all(not item["errors"] and item["max_ms"] <= args.max_latency_ms
                 for item in results.values()) and (ready or not args.require_synced)
    print(json.dumps({"url": args.url, "passed": passed, "synced_on_all_observations": ready,
                      "max_latency_ms": args.max_latency_ms, "routes": results}, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
