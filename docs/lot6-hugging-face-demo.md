# Lot 6 — Hugging Face Static Space (public presentation)

## Current presentation design — 1 December 2026

The [public Space](https://huggingface.co/spaces/TheDigitalPhenix/tdp-ai-handoff-integrity-monitor) is a **read-only public overview** of the AI Handoff Integrity Monitor, not an internal diagnostic console.

The public page highlights:
- What the system does and which AI-component handoff contracts it checks
- Conceptual A → B → C handoff with scoped PASS / ALERT / UNKNOWN semantics
- Three capabilities: continuity, observed integrity, authorized changes
- **Aggregate-only** reproducible local synthetic evidence, with a separate targeted before/after comparison
- A short, accurate limitation statement and link to the full public GitHub technical source

The page does **not** show individual scenario IDs, detailed error codes, full benchmark rows, private data, client input, live execution or remote-custody claims.

### Public deployment package

The generated directory `demo/dist` is cleared before each build and contains only these four reviewed files:

1. `README.md` — Space metadata and high-level description
2. `index.html` — accessible static public interface
3. `report.json` — schema v2, historical benchmark **aggregates only**
4. `comparison.json` — schema v2, targeted follow-up replay **aggregates only**

The original **155-row historical benchmark** remains in the GitHub-run synthetic evaluator; it is **not removed from GitHub or rewritten**. The **13 targeted cases** are independently recreated and tested with additional local format observations; their per-scenario details remain in the GitHub test source/code, not the Space JSON. This replay does not establish that all 66 historic abstentions have been reevaluated or that a handoff over two independently administered environments is proven.

The GitHub CI tests the actual internal benchmark and replay, checks the static JavaScript and checks an exact public JSON allowlist. The manual workflow `.github/workflows/publish-hf-static.yml` republishes those same four filenames to the existing public Space; it is not triggered automatically on push.

### Evidence and confidentiality boundaries

Only synthetic aggregate test counts and generic capability descriptions are in the public static export. This reduces on-page diagnostic exposure, but does **not** make GitHub code and historically published Space file revisions private. Publishing a new revision does not erase old Git history or historical snapshots.

### Status

- [x] Public presentation and aggregate-only export implemented on GitHub `main`
- [ ] Latest CI for updated page and bundle confirmed green
- [ ] Manual publication workflow executed on `main`
- [ ] Public Space inspected for layout and aggregate-only JSON
- [ ] Return to Lot 5 independent receiver test

No new runtime services, customer data, uploaded files, inference calls or paid hardware are introduced.
