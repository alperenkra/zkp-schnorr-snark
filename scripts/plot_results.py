"""Turn results/*.json into the figures used in the project report.

    python scripts/plot_results.py      -> results/figures/*.png
"""

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import FuncFormatter  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "results"
FIG = RES / "figures"

BLUE, ORANGE = "#2a78d6", "#eb6834"
INK, INK2, GRID, SURFACE = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "axes.edgecolor": GRID,
    "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
    "axes.titleweight": "bold", "axes.titlesize": 12, "axes.titlecolor": INK,
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.dpi": 200,
})

LABELS = {"secp256k1": "Schnorr\nsecp256k1", "modp-2048": "Schnorr\nMODP-2048",
          "modp-3072": "Schnorr\nMODP-3072", "modp-4096": "Schnorr\nMODP-4096",
          "groth16": "zk-SNARK\nGroth16", "plonk": "zk-SNARK\nPLONK"}


def load():
    schnorr = json.loads((RES / "schnorr_bench.json").read_text())
    snark = json.loads((RES / "snark_bench.json").read_text())
    order = ["secp256k1", "modp-2048", "modp-3072", "modp-4096"]
    rows = {g["group"]: g for g in schnorr["groups"]}
    systems = [(n, rows[n]["prove"]["median_ms"], rows[n]["verify"]["median_ms"], rows[n]["proof_bytes"]) for n in order]
    systems += [(s["scheme"], s["prove"]["median_ms"], s["verify"]["median_ms"], s["proof_raw_bytes"]) for s in snark["schemes"]]
    return schnorr, snark, systems


def style(ax):
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.tick_params(length=0)


def fmt_ms(v):
    return f"{v:.1f}" if v < 100 else f"{v:.0f}"


def fig_times(systems):
    fig, ax = plt.subplots(figsize=(9, 4.6))
    n = len(systems)
    w = 0.38
    xs = range(n)
    prove = [s[1] for s in systems]
    verify = [s[2] for s in systems]
    b1 = ax.bar([x - w / 2 - 0.01 for x in xs], prove, w, color=BLUE, label="Prove")
    b2 = ax.bar([x + w / 2 + 0.01 for x in xs], verify, w, color=ORANGE, label="Verify")
    ax.set_yscale("log")
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g}"))
    for bars in (b1, b2):
        for bar in bars:
            ax.annotate(fmt_ms(bar.get_height()), (bar.get_x() + bar.get_width() / 2, bar.get_height()),
                        xytext=(0, 3), textcoords="offset points", ha="center", fontsize=8, color=INK2)
    ax.set_xticks(list(xs), [LABELS[s[0]] for s in systems])
    ax.set_ylabel("Median time (ms, log scale)")
    ax.set_title("Proving and verification time", loc="left")
    ax.axvline(3.5, color=GRID, linewidth=1)
    ax.legend(frameon=False, loc="upper left")
    style(ax)
    fig.text(0.01, 0.01, "Schnorr: pure Python, one proof of knowledge of a discrete log.  "
             "zk-SNARK: snarkjs (JS/WASM), 610-constraint age-check circuit, includes witness generation.",
             fontsize=7.5, color=INK2)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    fig.savefig(FIG / "fig1_prove_verify_time.png")
    plt.close(fig)


def fig_sizes(systems):
    fig, ax = plt.subplots(figsize=(9, 4.2))
    names = [LABELS[s[0]] for s in systems]
    sizes = [s[3] for s in systems]
    bars = ax.bar(names, sizes, 0.55, color=BLUE)
    for bar in bars:
        ax.annotate(f"{int(bar.get_height())} B", (bar.get_x() + bar.get_width() / 2, bar.get_height()),
                    xytext=(0, 3), textcoords="offset points", ha="center", fontsize=8.5, color=INK2)
    ax.set_ylabel("Proof size (bytes)")
    ax.set_title("Proof size", loc="left")
    ax.axvline(3.5, color=GRID, linewidth=1)
    style(ax)
    fig.text(0.01, 0.01, "Raw encoding: Schnorr = commitment t + response s; Groth16 = 2 G1 + 1 G2 points; "
             "PLONK = 9 G1 points + 6 field elements (BN254, uncompressed).", fontsize=7.5, color=INK2)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    fig.savefig(FIG / "fig2_proof_size.png")
    plt.close(fig)


def fig_soundness(schnorr):
    rows = schnorr["soundness"]
    bits = [r["challenge_bits"] for r in rows]
    emp = [max(r["empirical"], 1e-5) for r in rows]
    theo = [r["theoretical"] for r in rows]
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    ax.plot(bits, theo, color=ORANGE, linewidth=2, label="Theory: 2^-k")
    ax.plot(bits, emp, color=BLUE, linewidth=0, marker="o", markersize=8,
            markeredgecolor=SURFACE, markeredgewidth=2, label=f"Measured ({rows[0]['trials']} trials each)")
    ax.set_yscale("log", base=2)
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"1/{round(1 / v)}" if v < 1 else "1"))
    ax.set_xticks(bits)
    ax.set_xlabel("Challenge length k (bits)")
    ax.set_ylabel("Cheater acceptance rate")
    ax.set_title("Soundness: a prover without x is caught", loc="left")
    ax.legend(frameon=False)
    style(ax)
    fig.tight_layout()
    fig.savefig(FIG / "fig3_soundness.png")
    plt.close(fig)


def main():
    FIG.mkdir(parents=True, exist_ok=True)
    schnorr, _snark, systems = load()
    fig_times(systems)
    fig_sizes(systems)
    fig_soundness(schnorr)
    print("figures written to", FIG)


if __name__ == "__main__":
    main()
