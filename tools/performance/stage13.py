#!/usr/bin/env python3
"""Run synthetic Go performance fixtures; no production credentials or database."""
import argparse
import json
import os
import platform
import re
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKAGES = (
    "cdncache", "core", "diagnostics", "httpflux", "netbudget", "netstream",
    "processing", "remoteagent", "store", "workeripc",
)
# Timings of integration scenarios include fixture setup/teardown; not throughput.
SCENARIOS = {
    "core": ("TestDirectPipelineRevisionRestore", "TestHybridCDNDelivery",
             "TestCDNSegmentsRevalidationAndPurge", "TestHTTPSFileServiceLive",
             "TestLiveSFTPFileService", "TestWebDAVLive", "TestEmbeddedTCPProxy",
             "TestEmbeddedUDPRelay", "TestEmbeddedForwardProxy",
             "TestCoreWorkerDispatchAndPlacement"),
    "httpflux": ("TestRelayAndSecurity", "TestStreamingUploadLimits"),
    "remoteagent": ("TestLeasedStaticSupervisor",),
}
EXPECTED_CASES = dict(cdncache=2, core=2, diagnostics=3, httpflux=2, netbudget=1,
                      netstream=1, processing=1, remoteagent=1, store=2, workeripc=1)
BENCH_RE = re.compile(r"^(BenchmarkStage13\S+)\s+(\d+)\s+(.+)$")
PROFILE_OPTIONS = ("cpu", "mem", "mutex", "block")


def command(args, timeout=600, env=None):
    print("+", " ".join(map(str, args)), flush=True)
    result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=timeout,
                            env=env)
    if result.returncode:
        print(result.stdout, file=sys.stderr)
        print(result.stderr, file=sys.stderr)
        raise RuntimeError(f"command failed ({result.returncode})")
    return result.stdout


def events(raw):
    for line in raw.splitlines():
        if line.strip():
            yield json.loads(line)


def parse_bench(raw):
    samples = {}
    partial = {}
    for event in events(raw):
        if event.get("Action") != "output":
            continue
        package = event["Package"]
        # Go may split one benchmark line over multiple JSON output events.
        chunk = partial.get(package, "") + event.get("Output", "")
        lines = chunk.split("\n")
        partial[package] = lines.pop()
        for line in lines:
            match = BENCH_RE.match(line.strip())
            if not match:
                continue
            name, iterations, tail = match.groups()
            parts = tail.split()
            if len(parts) % 2:
                raise ValueError(f"invalid benchmark metrics: {line}")
            metrics = {parts[i + 1]: float(parts[i]) for i in range(0, len(parts), 2)}
            if "ns/op" not in metrics:
                raise ValueError(f"missing timing: {line}")
            key = event["Package"] + ":" + name
            samples.setdefault(key, []).append({"iterations": int(iterations), **metrics})
    return samples


def identity(machine, cpu, benchtime, count):
    env = json.loads(command(["go", "env", "-json", "GOOS", "GOARCH", "GOVERSION", "CGO_ENABLED"]))
    return {"machine": machine, "cpu": cpu, "benchtime": benchtime, "count": count,
            "logical_cpus": os.cpu_count(), "platform": platform.platform(),
            "go": env}


def compare(baseline, current):
    if baseline["environment"] != current["environment"]:
        raise ValueError("baseline environment differs; use the same host, Go and settings")
    old, new = baseline["benchmarks"], current["benchmarks"]
    if old.keys() != new.keys():
        raise ValueError("benchmark coverage differs")
    results = {}
    for key in sorted(old):
        fields = {}
        for field in ("ns/op", "B/op", "allocs/op", "MB/s"):
            if not all(field in sample for sample in old[key] + new[key]):
                continue
            a = statistics.median(sample[field] for sample in old[key])
            b = statistics.median(sample[field] for sample in new[key])
            delta = None if a == 0 else round((b - a) / a * 100, 2)
            regression = (b < a * .90 if field == "MB/s" else b > a * 1.10)
            fields[field] = {"baseline": a, "current": b, "change_percent": delta,
                             "review": regression}
        results[key] = fields
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True,
                        help="new report directory (must not exist)")
    parser.add_argument("--machine", required=True, help="operator-defined non-secret host label")
    parser.add_argument("--cpu", type=int, default=2)
    parser.add_argument("--benchtime", default="1s")
    parser.add_argument("--count", type=int, default=5)
    parser.add_argument("--scenarios", action="store_true")
    parser.add_argument("--idle", action="store_true")
    parser.add_argument("--profile", choices=PACKAGES,
                        help="separate CPU/heap/mutex/block/trace run for one package")
    parser.add_argument("--baseline", type=Path)
    args = parser.parse_args()
    if not 1 <= args.cpu <= 64 or not 1 <= args.count <= 20:
        parser.error("cpu must be 1–64 and count 1–20")
    if not re.fullmatch(r"[1-9][0-9]*(?:ms|s|x)", args.benchtime):
        parser.error("benchtime must be positive integer ms, s or x")
    amount = int(re.match(r"[0-9]+", args.benchtime).group())
    limit = 60000 if args.benchtime.endswith("ms") else 60 if args.benchtime.endswith("s") else 1000000
    if amount > limit:
        parser.error("benchtime exceeds bounded run limit")
    if args.baseline and (args.count < 3 or args.benchtime.endswith("x")):
        parser.error("comparison requires at least three timed repetitions")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    env = identity(args.machine, args.cpu, args.benchtime, args.count)
    commit = command(["git", "rev-parse", "HEAD"]).strip()
    report = {"format": 1, "commit": commit, "environment": env, "benchmarks": {}}
    for package in PACKAGES:
        raw = command(["go", "test", "-json", "-run", "^$", "-bench", "^BenchmarkStage13",
                       "-benchmem", "-count", str(args.count), "-cpu", str(args.cpu),
                       "-benchtime", args.benchtime, "-timeout", "8m", "./internal/" + package])
        (out / (package + ".jsonl")).write_text(raw, encoding="utf-8")
        parsed = parse_bench(raw)
        if len(parsed) != EXPECTED_CASES[package] or any(len(samples) != args.count for samples in parsed.values()):
            raise RuntimeError(f"missing benchmark samples in {package}")
        report["benchmarks"].update(parsed)
    if args.scenarios:
        if env["go"]["GOOS"] != "linux":
            raise ValueError("native scenario suite requires Linux")
        report["scenarios"] = {}
        for package, names in SCENARIOS.items():
            raw = command(["go", "test", "-json", "-count=1", "-timeout=5m",
                           "-run", "^(" + "|".join(names) + ")$", "./internal/" + package])
            (out / (package + "-scenarios.jsonl")).write_text(raw, encoding="utf-8")
            elapsed = {e["Test"]: e["Elapsed"] for e in events(raw)
                       if e.get("Action") == "pass" and e.get("Test") in names}
            if elapsed.keys() != set(names):
                raise RuntimeError(f"missing native scenarios in {package}")
            report["scenarios"].update(elapsed)
    if args.idle:
        raw = command(["go", "test", "-json", "-count=1", "-run", "^TestStage13IdleSample$",
                       "-timeout=30s", "./internal/core"],
                      env={**os.environ, "CONFLUX_BENCH_IDLE": "1"})
        (out / "idle.jsonl").write_text(raw, encoding="utf-8")
        samples = [json.loads(e["Output"].split("STAGE13_IDLE ", 1)[1])
                   for e in events(raw) if "STAGE13_IDLE " in e.get("Output", "")]
        if len(samples) != 1:
            raise RuntimeError("missing idle sample")
        sample = samples[0]
        if env["go"]["GOOS"] == "linux":
            ticks = sample["after"]["process_cpu_ticks"] - sample["before"]["process_cpu_ticks"]
            sample["process_cpu_percent_one_core"] = 100 * ticks / os.sysconf("SC_CLK_TCK") / sample["interval_seconds"]
        report["idle_go_runtime"] = sample
    if args.profile:
        profile_dir = out / "profiles"
        profile_dir.mkdir()
        flags = [f"-{kind}profile={profile_dir / (kind + '.pprof')}" for kind in PROFILE_OPTIONS]
        # Keep the test executable next to profiles for offline go tool pprof.
        command(["go", "test", "-run", "^$", "-bench", "^BenchmarkStage13",
                 "-benchtime=2s", "-count=1", "-cpu", str(args.cpu), "-timeout=5m",
                 "-o", str(profile_dir / "fixture.test"), *flags,
                 "-trace=" + str(profile_dir / "runtime.trace"),
                 "./internal/" + args.profile])
    if args.baseline:
        report["comparison"] = compare(json.loads(args.baseline.read_text(encoding="utf-8")), report)
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Saved {out / 'report.json'}")


if __name__ == "__main__":
    main()
