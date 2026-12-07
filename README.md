# ForenSynth AI — DFIR Report Synthesizer

ForenSynth AI is a DFIR-focused log summarization engine that ingests **Chainsaw/Sigma detections**, groups them, and produces:

- Executive summary mapped to **MITRE ATT&CK**
- Micro-cluster summaries
- HTML visual report (heatmap + MITRE-phase donuts)
- CSV evidence appendix
- Actual OpenAI usage & cost summary
- Integrity metadata, timelines, and breakdowns

## Versions, workflow, and live demo

This branch documents the **v2.3.4 historical workflow**. The **v2.4 beta** is separately available as a [draft pull request](https://github.com/LuCamachoJr/ForenSynth-AI/pull/10), not a promoted release. Use that branch's README and CLI when evaluating the beta.

**Original lab workflow:** Windows lab simulator activity → Windows/Sysmon EVTX collection → Chainsaw hunt using Sigma rules → detection JSON → ForenSynth report → analyst review. The [DFIR Journey lab guide](https://lucamachojr.github.io/dfir-journey/posts/lab-setup-telemetry-guide/) documents the acquisition and hunt stages. ForenSynth is not the telemetry producer, and a Sigma match is a lead, not a diagnosis of compromise.

- [Historical v2.3.4 lab report](https://lucamachojr.github.io/dfir-journey/forensynth/2025-11-02-polish-run/): an AI-assisted lab artifact, not a confirmed incident. Its narrative requires independent evidence review.
- [v2.4 synthetic evidence report](https://lucamachojr.github.io/dfir-journey/forensynth/v2.4-demo/): a pre-generated HTML result from a synthetic Chainsaw-shaped fixture, with AI off. It demonstrates processing and evidence traceability, not native Windows capture or detection accuracy.
- [GitHub Pages](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages) hosts the generated HTML. Python/Chainsaw run locally or in a controlled build step, not on visitor requests. Publish only reviewed synthetic or approved sanitized artifacts; never publish private logs or put an API key in browser code.

## My role in the project

I started ForenSynth AI because I wanted to spend less time writing forensic reports from scratch. I designed a workflow that brings Windows event-log evidence into one place so AI can help correlate related findings and draft the full report. I required an evidence appendix and integrity metadata so I can trace findings back to the evidence. I review the draft for clarity and thoroughness and decide when it’s ready to submit.

I used AI to write the code, reviewed the results, and directed changes as the tool evolved.

---

# Versions (tags)

- **v1.0.0** — Chainsaw Summarizer (static + 3.5)
- **v2.0.0** — First “ForenSynth AI”
- **v2.1.0** — Resilience & retries
- **v2.2.0** — Dev-stream visuals (heatmap)
- **v2.3.2** — Max Fidelity (deterministic two-pass)
- **v2.3.3** — Visual Release (KPI cards + heatmap)
- **v2.3.4** — **Polish: donuts + heatmap, sampling governor, CSV export, real cost calculations (historical baseline)**

---

# Quickstart (v2.3.3 Visual)

> v2.3.3 is kept as a “pure visuals” baseline.  
> For the *latest* visuals + sampling + CSV, use **v2.3.4 Polish** (see below).

## Setup

Create a virtual environment and install dependencies:

    python -m venv venv
    venv\Scripts\activate  # Windows
    pip install -r requirements.txt

## Run (v2.3.3 Visual)

    python .\src\v2.3.3\forensynth_ai_v2_3_3_visual.py ^
      --input "E:\Case\detections.json" ^
      --outdir "E:\Case\report" ^
      --html ^
      --integrity

### Outputs (v2.3.3)

- HTML report
- Markdown summary
- Integrity meta
- Evidence snapshot

---

# v2.3.4 Polish (historical baseline)

`src/v2.3.4/forensynth_ai_v2_3_4_polish.py` is the latest historical iteration documented on this branch.

## What’s new in v2.3.4

**MITRE-mapped donut charts**

- Donuts by phase:
  - Execution
  - Persistence
  - Discovery
  - Lateral Movement
  - Defense Evasion
  - Unmapped / Multiple

**Heatmap polish**

- Caption under the heatmap
- EventID footnote (e.g., 1 = Process Create, 13 = Registry, 4104 = ScriptBlock)
- Consistent color palette with the donuts

**Sampling Governor**

Designed for **2k–3k detections** so you can still get a clean, readable report:

- `--limit-detections N`  
- `--sample-step N` (stratified sampling)

Example:  
2705 detections → step 3 → 902 summarized detections → much better runtime and cost.

**CSV Evidence Appendix**

`--export-evidence-csv` produces a CSV with:

- Rule → count → ATT&CK phase
- Entities (users, accounts, tasks, etc.)
- Key timestamps

This is meant as a pivot table for analysts.

**Real OpenAI cost**

- Uses real `response.usage` token counts instead of estimates
- Cost section now matches the OpenAI dashboard for the run

**Micro-cap governor**

- Caps number of micro-summaries by both detection count and token budget
- Keeps final merge latency + cost under control while preserving coverage

**Meta improvements**

- “Selected micros: X / Y blocks” shown in the report
- EventID explanation footnote near the visuals
- More readable legends
- Cleaner HTML structure

---

# Running v2.3.4 Polish

Typical usage on Windows:

    python .\src\v2.3.4\forensynth_ai_v2_3_4_polish.py ^
      --input "E:\Case\detections.json" ^
      --outdir "E:\Case\polish-report" ^
      --html ^
      --integrity ^
      --export-evidence-csv ^
      --chart-style both ^
      --limit-detections 1000 ^
      --sample-step 3

Outputs:

- `forensynth_report_YYYY-MM-DD.html`
- `forensynth_summary_YYYY-MM-DD.md`
- `evidence.csv`
- `meta.txt`
- `detections.json` (input copy or reference)

---

# Sampling Notes (POC)

Example production-style POC run:

- Raw detections: **2705**
- Sampling: `step=3`, `limit-detections=1000` → **902** used for micro summaries
- Runtime: **~5 minutes** on a Kali VM
- Cost: **~$0.07** (gpt-5-mini + gpt-5 combo)

This makes it feasible to:

- Run repeatedly on lab data
- Show to hiring managers / mentors
- Use in HTB/DFIR write-ups without breaking the bank

---

# Examples

Example folder structure:

    examples/
      2025-11-02-polish-run/
        forensynth_summary_2025-11-02.md
        forensynth_report_2025-11-02.html
        evidence.csv
        detections.json

These artifacts can be used for:

- Portfolio / GitHub “Featured” items
- LinkedIn posts
- Walk-through blog posts
- DFIR demos and training

---

# CLI Differences (v2.3.4 vs v2.3.3)

New or important flags in **v2.3.4**:

- `--chart-style {bar,donuts,both}`  
  Controls visuals: classic bar heatmap, MITRE donuts, or both.

- `--export-evidence-csv`  
  Writes an `evidence.csv` appendix for further analysis.

- `--limit-detections N`  
  Hard cap on total detections fed into micro summaries.

- `--sample-step N`  
  Stratified down-sampling of detections (e.g., every 3rd).

- `--max-input-tokens N`  
  Safety guard for very large runs (protects against out-of-control token usage).

View full CLI help:

    python .\src\v2.3.4\forensynth_ai_v2_3_4_polish.py --help

---

# Project Vision

ForenSynth AI started as a “vibe-coded” idea coming out of a Windows Event Logs & Finding Evil lab (HTB-style) and evolved into a working DFIR assistant:

- Uses Chainsaw + Sigma to detect patterns in Windows/Sysmon telemetry
- Uses an LLM to compress noisy detections into:
  - Executive report
  - Micro-cluster summaries
  - Visual MITRE overview
- Wraps it in:
  - Sampling guards (cost + time)
  - Evidence exports (CSV)
  - Real cost transparency

The project reflects a modern approach to DFIR where:

- **Analyst** designs the workflow and interpretation
- **AI** helps with pattern recognition and summarization
- **Tools** retain distinct roles: Windows/Sysmon records events; Chainsaw and Sigma produce detection matches.

ForenSynth AI is not a “push-button forensics solution.”  
It is a **DFIR co-pilot**: it accelerates triage and reporting, but **the human analyst still makes the call.**
