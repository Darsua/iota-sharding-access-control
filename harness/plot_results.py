#!/usr/bin/env python3
"""Generate publication-grade TPS, latency, and storage crossover plots from bench.py JSON."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt


def find_crossover_alpha(
    alphas: list[float], tps_vals: list[float], baseline_tps: float
) -> float | None:
    """Linearly interpolate the first alpha where sharded TPS drops below monolithic baseline."""
    for i in range(len(alphas) - 1):
        y0, y1 = tps_vals[i], tps_vals[i + 1]
        if y0 >= baseline_tps > y1:
            t = (y0 - baseline_tps) / (y0 - y1)
            return alphas[i] + t * (alphas[i + 1] - alphas[i])
    return None


def plot_benchmark(data: dict[str, Any], out_png: Path, out_pdf: Path | None) -> dict[str, Any]:
    results = data["results"]
    mono = next(r for r in results if r["mode"] == "monolithic")
    mono_tps = mono["tps"]
    mono_p50 = mono["exec_latency_ms"]["all"]["p50_ms"]

    by_k: dict[int, list[dict[str, Any]]] = {}
    for r in results:
        if r["mode"] == "sharded":
            by_k.setdefault(int(r["k"]), []).append(r)
    for k in by_k:
        by_k[k].sort(key=lambda x: x["alpha"])

    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 10,
            "axes.titlesize": 11,
            "axes.titleweight": "bold",
            "axes.grid": True,
            "grid.alpha": 0.3,
            "grid.linestyle": "--",
        }
    )

    fig, (ax_tps, ax_lat) = plt.subplots(1, 2, figsize=(11.5, 4.6), dpi=180)

    colors = {2: "#1f77b4", 3: "#2ca02c"}
    markers = {2: "o", 3: "s"}

    # Shaded typical Smart Campus locality zone (alpha in [0.0, 0.3])
    ax_tps.axvspan(0.0, 0.30, color="#2ca02c", alpha=0.07, label="Smart Campus locality (α ≤ 0.30)")
    ax_lat.axvspan(0.0, 0.30, color="#2ca02c", alpha=0.07)

    # Monolithic reference lines
    ax_tps.axhline(
        mono_tps,
        color="#d62728",
        linestyle="--",
        linewidth=1.8,
        label=f"Monolithic k=1 ({mono_tps:.1f} TPS)",
    )
    ax_lat.axhline(
        mono_p50,
        color="#d62728",
        linestyle="--",
        linewidth=1.8,
        label=f"Monolithic k=1 ({mono_p50:.0f} ms)",
    )

    crossovers: dict[int, float | None] = {}
    for k, pts in sorted(by_k.items()):
        xs = [p["alpha"] for p in pts]
        ys_tps = [p["tps"] for p in pts]
        ys_p50 = [p["exec_latency_ms"]["all"]["p50_ms"] for p in pts]

        ax_tps.plot(
            xs,
            ys_tps,
            color=colors.get(k, "#333333"),
            marker=markers.get(k, "^"),
            linewidth=2.2,
            markersize=6.5,
            label=f"Sharded k={k}",
        )
        ax_lat.plot(
            xs,
            ys_p50,
            color=colors.get(k, "#333333"),
            marker=markers.get(k, "^"),
            linewidth=2.2,
            markersize=6.5,
            label=f"Sharded k={k}",
        )

        alpha_max = find_crossover_alpha(xs, ys_tps, mono_tps)
        crossovers[k] = round(alpha_max, 3) if alpha_max is not None else None
        if alpha_max is not None:
            ax_tps.scatter([alpha_max], [mono_tps], color=colors.get(k, "#333"), zorder=6, s=55, edgecolor="white")
            y_off = -28 if k == 2 else 34
            x_off = -34 if k == 2 else -108
            ax_tps.annotate(
                rf"$\alpha_{{\max}}(k={k}) \approx {alpha_max:.2f}$",
                xy=(alpha_max, mono_tps),
                xytext=(x_off, y_off),
                textcoords="offset points",
                fontsize=8.5,
                fontweight="bold",
                color=colors.get(k, "#333"),
                bbox={"boxstyle": "round,pad=0.2", "fc": "white", "ec": "none", "alpha": 0.85},
                arrowprops={"arrowstyle": "->", "color": colors.get(k, "#333"), "lw": 0.9},
            )

    cfg = data["config"]
    ax_tps.set_title("Aggregate Throughput (TPS) vs. Cross-Shard Ratio (α)")
    ax_tps.set_xlabel("Cross-Shard Transaction Ratio (α)")
    ax_tps.set_ylabel("Throughput (TPS)")
    ax_tps.set_xlim(-0.03, 0.83)
    ax_tps.set_ylim(0, max(max(p["tps"] for p in results) * 1.15, mono_tps * 1.2))
    ax_tps.legend(loc="upper right", fontsize=8.5, framealpha=0.92)

    ax_lat.set_title("Median Authorization Latency (p50) vs. α")
    ax_lat.set_xlabel("Cross-Shard Transaction Ratio (α)")
    ax_lat.set_ylabel("Execution Latency p50 (ms)")
    ax_lat.set_xlim(-0.03, 0.83)
    ax_lat.set_ylim(0, max(p["exec_latency_ms"]["all"]["p50_ms"] for p in results) * 1.15)
    ax_lat.legend(loc="upper left", fontsize=8.5, framealpha=0.92)

    fig.suptitle(
        f"IOTA Move Horizontal Sharding Crossover (0.5 vCPU/shard, {cfg['workers']} concurrent workers, {cfg['workers'] * cfg['txs_per_worker']} txs/point)",
        fontsize=11.5,
        fontweight="bold",
        y=0.99,
    )
    fig.tight_layout(rect=(0, 0, 1, 0.94))

    out_png.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_png, dpi=180)
    if out_pdf is not None:
        out_pdf.parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(out_pdf)
    plt.close(fig)

    return {
        "monolithic_tps": mono_tps,
        "monolithic_p50_ms": mono_p50,
        "alpha_max": crossovers,
        "out_png": str(out_png),
        "out_pdf": str(out_pdf) if out_pdf else None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Plot IOTA Move sharding crossover curves.")
    parser.add_argument("input_json", type=Path, help="Benchmark JSON file from bench.py")
    parser.add_argument("--png", type=Path, required=True, help="Output PNG path")
    parser.add_argument("--pdf", type=Path, default=None, help="Optional vector PDF path")
    args = parser.parse_args()

    data = json.loads(args.input_json.read_text(encoding="utf-8"))
    summary = plot_benchmark(data, args.png, args.pdf)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
