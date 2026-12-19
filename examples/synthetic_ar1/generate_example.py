"""Generate a small deterministic AR(1) canonical DecompStat v0.1 example dataset."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import yaml


def generate_synthetic_ar1(out_dir: Path, *, seed: int = 20260101, n_samples: int = 60) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(seed)

    pairs = [
        ("R:ASP:10", "L:LIG:1", -6.2, -5.1, 0.65),
        ("R:ARG:24", "L:LIG:1", -4.8, -5.6, 0.70),
        ("R:TRP:42", "L:LIG:1", -3.1, -2.9, 0.45),
        ("R:TYR:58", "L:LIG:1", -2.2, -1.4, 0.55),
        ("R:GLU:71", "L:LIG:1", -1.5, -2.4, 0.60),
        ("R:ALA:85", "L:LIG:1", -0.4, -0.3, 0.25),
    ]

    rows: list[dict[str, object]] = []
    for method_id, shift_idx in [("GB_IGB2", 2), ("GB_IGB5", 3)]:
        for res_1, res_2, mean_a, mean_b, phi in pairs:
            mu = mean_a if shift_idx == 2 else mean_b
            eps = rng.normal(0.0, 0.35, size=n_samples)
            series = np.empty(n_samples, dtype=float)
            series[0] = mu + eps[0]
            for t in range(1, n_samples):
                series[t] = mu + phi * (series[t - 1] - mu) + eps[t]
            for t in range(n_samples):
                rows.append(
                    {
                        "sample_id": f"F{t + 1:04d}",
                        "system_id": "SYNTH_AR1",
                        "state_id": "BOUND",
                        "method_id": method_id,
                        "res_1": res_1,
                        "res_2": res_2,
                        "energy_total": round(float(series[t]), 6),
                        "frame_id": t + 1,
                        "replica_id": "R1",
                        "time_ps": float(t * 20),
                        "energy_unit": "kcal/mol",
                        "component": "total",
                    }
                )

    csv_path = out_dir / "energies.csv"
    pd.DataFrame(rows).to_csv(csv_path, index=False, lineterminator="\n")

    meta_path = out_dir / "metadata.yaml"
    meta = {
        "schema_version": "0.1",
        "energy_unit": "kcal/mol",
        "sign_convention": "negative_is_stabilizing",
        "snapshots_shared_across_methods": True,
        "snapshot_definition": "Synthetic paired AR(1) frames F0001..F0060 shared across GB_IGB2 and GB_IGB5.",
        "provenance": {
            "generator": "examples/synthetic_ar1/generate_example.py",
            "seed": seed,
        },
    }
    meta_path.write_text(yaml.safe_dump(meta, sort_keys=False), encoding="utf-8")
    return csv_path, meta_path


if __name__ == "__main__":
    generate_synthetic_ar1(Path(__file__).resolve().parent)
