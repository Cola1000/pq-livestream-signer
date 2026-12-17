"""Summarizes the experiment results for the paper: reads results/ and writes
results/summary.md (Markdown tables). Python standard library only.

    python analysis/summarize.py

For each kind of result, the newest file is used (sorted by name, which includes the time).
"""
import csv
import json
import math
import statistics
from pathlib import Path

RESULTS = Path(__file__).resolve().parent.parent / "results"


def latest(pattern):
    files = sorted(RESULTS.glob(pattern))
    return files[-1] if files else None


def pct(values, p):
    """Nearest-rank percentile (same as the Rust programs)."""
    s = sorted(values)
    return s[max(1, math.ceil(len(s) * p / 100)) - 1]


def stats(values):
    return {
        "n": len(values),
        "median": statistics.median(values),
        "p95": pct(values, 95),
        "max": max(values),
    }


def fmt_ms(us):
    return f"{us / 1000:.3f}" if us < 10_000 else f"{us / 1000:.1f}"


def read_rows(path):
    """`op,n,min,median,mean,p95,max,stack` lines from pico-bench or e1 (PC) output."""
    rows = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.strip().split(",")
        if len(parts) == 8 and parts[1].isdigit() and not line.startswith(("op,", "sample,", "digest,")):
            rows[parts[0]] = {
                "n": int(parts[1]),
                "median": float(parts[3]),
                "p95": float(parts[5]),
                "max": float(parts[6]),
                "stack": parts[7],
            }
    return rows


def read_samples(path, offset=0):
    """`sample,<op>,<i>,<us>` lines -> {op: {message index: us}}. `offset` = message index of sample 0."""
    d = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.strip().split(",")
        if len(parts) >= 4 and parts[0] == "sample":
            d.setdefault(parts[1], {})[int(parts[2]) + offset] = float(parts[3])
    return d


# e1 on the PC skips 20 warm-up rounds (messages 0..19), so sample j on the PC is message j + 20;
# in pico-bench sample i is message i.
PC_WARMUP = 20


def rejection_levels(out, pc_file, pico_file):
    """ML-DSA signing time per message, PC vs Pico. Same keys and messages, and ML-DSA is deterministic, so
    the number of repetitions (rejection sampling) per message is also the same on both sides."""
    pc, pico = read_samples(pc_file, PC_WARMUP), read_samples(pico_file)
    for op in ("mldsa44_fips204_sign", "hybrid_fips204_sign"):
        if op not in pc or op not in pico:
            continue
        keys = sorted(set(pc[op]) & set(pico[op]))
        x, y = [pc[op][k] for k in keys], [pico[op][k] for k in keys]
        # Levels: multiples of the step between levels above the fastest time
        # (the step is estimated from the Pico)
        base = min(y)
        firsts = sorted(set(round((v - base) / 1000) for v in y))
        step = statistics.median(b - a for a, b in zip(firsts, firsts[1:]) if b - a > 20) * 1000
        levels = {}
        for a, b in zip(x, y):
            levels.setdefault(round((b - base) / step), []).append((a, b))
        out.append(
            f"\n`{op}` per message ({len(keys)} messages present in both runs): Pearson r = "
            f"{statistics.correlation(x, y):.4f}. Times fall into evenly spaced levels; level k is k repetitions "
            f"of the signing loop above the fastest case.\n"
        )
        out.append("| Level | Messages | Pico median (ms) | PC median (ms) |")
        out.append("| --- | --- | --- | --- |")
        for k in sorted(levels):
            a, b = [p[0] for p in levels[k]], [p[1] for p in levels[k]]
            out.append(f"| {k} | {len(b)} | {statistics.median(b) / 1000:.1f} | {statistics.median(a) / 1000:.3f} |")
        mean_level = statistics.mean(k for k, v in levels.items() for _ in v)
        out.append(f"\nMean level {mean_level:.2f}, i.e. {mean_level + 1:.2f} passes of the signing loop per signature on average.")


def e1(out):
    pc_file, pico_file = latest("e1-pc-*.txt"), latest("pico-e1-*.txt")
    out.append("## E1: signing cost (median / p95, ms)\n")
    out.append(f"PC: `{pc_file.name if pc_file else '-'}`; Pico: `{pico_file.name if pico_file else '-'}`\n")
    pc = read_rows(pc_file) if pc_file else {}
    pico = read_rows(pico_file) if pico_file else {}
    out.append("| Operation | PC median | PC p95 | Pico median | Pico p95 | Pico max | Pico peak stack (B) | Pico / PC |")
    out.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for op in sorted(set(pc) | set(pico)):
        a, b = pc.get(op), pico.get(op)
        cells = [op]
        cells += [fmt_ms(a["median"]), fmt_ms(a["p95"])] if a else ["", ""]
        cells += [fmt_ms(b["median"]), fmt_ms(b["p95"]), fmt_ms(b["max"]), b["stack"]] if b else ["", "", "", ""]
        cells.append(f"{b['median'] / a['median']:.0f}x" if a and b else "")
        out.append("| " + " | ".join(cells) + " |")

    if pc_file and pico_file:
        rejection_levels(out, pc_file, pico_file)

    hash_file = latest("e1-hash-pc-*.csv")
    if hash_file:
        out.append(f"\nHash throughput on the PC (`{hash_file.name}`), MiB/s at the median:\n")
        out.append("| Size | SHA-256 | Ascon-Hash256 |")
        out.append("| --- | --- | --- |")
        by_size = {}
        for r in csv.DictReader(hash_file.open(encoding="utf-8")):
            by_size.setdefault(int(r["size_bytes"]), {})[r["algorithm"]] = r["throughput_mib_s"]
        for size, algs in sorted(by_size.items()):
            out.append(f"| {size // 1024} KiB | {algs.get('sha256', '')} | {algs.get('ascon-hash256', '')} |")

    for label, pattern in [("PC", "e1-bench-pc-*.csv"), ("Pico over USB", "e1-bench-pico-*.csv")]:
        f = latest(pattern)
        if not f:
            continue
        rows = list(csv.DictReader(f.open(encoding="utf-8")))
        host = [float(r["host_us"]) for r in rows]
        out.append(f"\nSigner backend, {label} (`{f.name}`), deployed `sign_segment` path, ms:\n")
        out.append("| Measured at | n | median | p95 | max |")
        out.append("| --- | --- | --- | --- | --- |")
        s = stats(host)
        out.append(f"| host (end to end) | {s['n']} | {fmt_ms(s['median'])} | {fmt_ms(s['p95'])} | {fmt_ms(s['max'])} |")
        dev = [float(r["device_us"]) for r in rows if r["device_us"]]
        if dev:
            s = stats(dev)
            out.append(f"| on the Pico | {s['n']} | {fmt_ms(s['median'])} | {fmt_ms(s['p95'])} | {fmt_ms(s['max'])} |")
            usb = [float(r["host_us"]) - float(r["device_us"]) for r in rows if r["device_us"]]
            s = stats(usb)
            out.append(f"| difference (USB + host) | {s['n']} | {fmt_ms(s['median'])} | {fmt_ms(s['p95'])} | {fmt_ms(s['max'])} |")


def e2(out):
    out.append("\n## E2: pipeline cost per segment (ms)\n")
    out.append("Added latency = from the segment file's last write to `stream.m3u8` listing it.\n")
    out.append("Component columns are medians; read and write are file I/O (segment read; sidecar and playlist writes).\n")
    out.append("| Signer | Segment | n | Segment size (KB) | Read | SHA-256 | Sign (host) | Sign (Pico) | Write | Added latency median | p95 | max | File |")
    out.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for signer in ("pc", "pico"):
        for length in (1, 2, 4):
            f = latest(f"e2-{signer}-{length}s-*.csv")
            if not f:
                continue
            rows = list(csv.DictReader(f.open(encoding="utf-8")))
            added = stats([float(r["mtime_to_publish_ms"]) * 1000 for r in rows])
            size = statistics.median(int(r["bytes"]) for r in rows) / 1000
            hash_us = statistics.median(float(r["hash_us"]) for r in rows)
            sign_us = statistics.median(float(r["sign_us"]) for r in rows)
            dev = [float(r["device_us"]) for r in rows if r["device_us"]]
            read_us = [float(r["read_us"]) for r in rows if r.get("read_us")]
            write_us = statistics.median(float(r["write_us"]) for r in rows)
            out.append(
                f"| {signer} | {length} s | {added['n']} | {size:.0f} | {fmt_ms(statistics.median(read_us)) if read_us else ''} | "
                f"{fmt_ms(hash_us)} | {fmt_ms(sign_us)} | {fmt_ms(statistics.median(dev)) if dev else ''} | {fmt_ms(write_us)} | "
                f"{fmt_ms(added['median'])} | {fmt_ms(added['p95'])} | "
                f"{fmt_ms(added['max'])} | `{f.name}` |"
            )
    for pattern in ("e2-wasm-*.json", "e2-overlay-*.json"):
        for f in sorted(RESULTS.glob(pattern))[-2:]:
            d = json.loads(f.read_text(encoding="utf-8"))
            out.append(f"\n`{f.name}`: {d.get('userAgent', '')}, crossOriginIsolated = {d.get('crossOriginIsolated')}\n")
            if "checkMs" in d:
                out.append("| Browser (WASM) | n | median | p95 | max |")
                out.append("| --- | --- | --- | --- | --- |")
                for key, name in [("signaturesMs", "both signatures"), ("hashMs", "SHA-256 of the segment"), ("checkMs", "full check")]:
                    s = d[key]
                    out.append(f"| {name} | {s['n']} | {s['median']:.3f} | {s['p95']:.3f} | {s['max']:.3f} |")
                out.append(f"\nSegment sizes: {sorted(d['segments'])} bytes")
            else:
                ms = [s["verifyMs"] for s in d["segments"] if s["verifyMs"] is not None]
                classes = {}
                for s in d["segments"]:
                    classes[s["cls"]] = classes.get(s["cls"], 0) + 1
                if ms:
                    s = stats(ms)
                    sizes = [x["segmentBytes"] for x in d["segments"] if x["segmentBytes"]]
                    out.append(
                        f"Live overlay: {len(d['segments'])} segments {classes}, median segment {statistics.median(sizes) / 1000:.0f} KB; "
                        f"check (hash + both signatures + chain) median {s['median']:.3f} ms, p95 {s['p95']:.3f} ms, "
                        f"max {s['max']:.3f} ms (first segment {ms[0]:.3f} ms, includes WASM warm-up)"
                    )


def e3(out):
    out.append("\n## E3: attack detection\n")
    for f in sorted(RESULTS.glob("e3-*-summary.csv")):
        lines = f.read_text(encoding="utf-8").splitlines()
        out.append(f"`{f.name}`: {lines[0].lstrip('# ')}\n")
        rows = list(csv.DictReader(lines[1:]))
        out.append("| Mode | Trials | Detected | Alarm (count) | Median delay (ms) | Max delay (ms) | False alarms | ok / glitch / gap / tamper | Lost requests (seg/sidecar) | All statuses |")
        out.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for r in rows:
            out.append(
                f"| {r['mode']} | {r['trials']} | {r['detected']} | {r['alarms']} | {r['median_delay_ms']} | {r['max_delay_ms']} | "
                f"{r['false_alarms']} | {r['ok']} / {r['glitch']} / {r['gap']} / {r['tamper']} | "
                f"{r['lost_segment_requests']}/{r['lost_sidecar_requests']} | {r.get('labels', '')} |"
            )
        out.append("")


def main():
    out = ["# Results summary (generated by experiment/analysis/summarize.py)\n"]
    e1(out)
    e2(out)
    e3(out)
    path = RESULTS / "summary.md"
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    print("\n".join(out))
    print(f"\nwritten to {path}")


if __name__ == "__main__":
    main()
