# Third-Party Notices and Licensing Boundaries

`decompstat-mcp` is distributed under the **MIT License** (`LICENSE`).

## 1. Upstream Scientific Dependencies

- **DecompStat (`decompstat == 1.0.1`)** — MIT License, copyright Yevgen Yurenko.
  - Repository: `https://github.com/yevgenyurenko/decompstat`
  - Software DOI: `10.5281/zenodo.23954247` (v1.0.0: `10.5281/zenodo.21935187`)
  - All statistical calculations in the `stats` module delegate directly to the unmodified `decompstat` v1.0.1 Python API.
- **FastMCP & Model Context Protocol Python SDK (`fastmcp`, `mcp`)** — Apache-2.0 / MIT.
- **Scientific Python Stack (`numpy`, `pandas`, `scipy`, `PyYAML`, `pydantic`)** — BSD / MIT licenses.

## 2. Explicit License & Content Exclusions

- **No GPL-3.0 Code Bundled or Imported:** AmberTools22-derived GPL-3.0 GB8 components (`gbneck.h` / `gb8_scoped_replay.py`) are strictly excluded from `decompstat-mcp`.
- **No Unlicensed Upstream Trajectories Redistributed:** Upstream third-party trajectories (including PC1/p17 Figshare `10.6084/m9.figshare.26792983.v1`, which has an unspecified license) are never redistributed in this repository.
- **Public Reference Datasets:** Optional regression tests reference public Zenodo archives by DOI and preserve original attribution: DecompStat RC5 (`10.5281/zenodo.24034056`, v1.0.0, CC BY 4.0 data / MIT scripts) and the DecompStat manuscript reproducibility archive (`10.5281/zenodo.22045660`, v1.0.2, CC BY 4.0) containing the Diclofenac–COX2 canonical tables derived from Mantargi (2025) Figshare trajectories (`10.6084/m9.figshare.30675641.v1`).
