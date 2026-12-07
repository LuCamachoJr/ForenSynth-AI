"""Replay an offline run's evidence handoff from its retained source bytes."""

import json
import re
from pathlib import Path

from .evidence import load_detections, normalize, sha256, stable_id
from .integrity import verify_run
from .report import baseline_findings, executive_markdown, html_report, markdown
from .validation import validate_document

_REQUIRED = {"input.original", "detections.json", "evidence.json", "report.md"}


def verify_provenance(directory, expected_source_sha256=None):
    """Verify structural traceability, not source authenticity or a finding's meaning."""
    root = Path(directory).resolve(strict=True)
    verify_run(root)
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    if not _REQUIRED <= manifest.keys():
        raise ValueError("Provenance requires manifest entries for the source, evidence and report")
    if (root / "report.html").exists() and "report.html" not in manifest:
        raise ValueError("HTML report is not listed in the manifest")

    digest = sha256(root / "input.original")
    if expected_source_sha256 is not None:
        if not re.fullmatch(r"[a-fA-F0-9]{64}", expected_source_sha256):
            raise ValueError("Expected source SHA-256 must be 64 hexadecimal characters")
        if expected_source_sha256.lower() != digest:
            raise ValueError("Source does not match the independently supplied SHA-256")

    document = json.loads((root / "evidence.json").read_text(encoding="utf-8"))
    validate_document(document)
    artifacts = document["artifacts"]
    bound = {}
    for kind, name in (("input", "input.original"), ("parsed_detections", "detections.json")):
        matching = [row for row in artifacts if row["kind"] == kind]
        if len(matching) != 1:
            raise ValueError(f"Expected one {kind} artifact")
        item = matching[0]
        path = root / name  # Never follow published path metadata.
        checksum = sha256(path)
        if (
            item["sha256"] != checksum
            or item["size_bytes"] != path.stat().st_size
            or item["id"] != stable_id("artifact", [kind, checksum])
        ):
            raise ValueError(f"{kind} artifact does not match retained bytes")
        bound[kind] = item
    if (
        bound["input"]["parent_ref"] is not None
        or bound["parsed_detections"]["parent_ref"] != bound["input"]["id"]
    ):
        raise ValueError(
            "Artifact ancestry does not link parsed detections to the preserved source"
        )

    source, counts = load_detections(root / "input.original", allow_rejected=True)
    canonical = (root / "detections.json").read_text(encoding="utf-8")
    expected = json.dumps({"detections": source}, ensure_ascii=False, indent=2) + "\n"
    if canonical != expected:
        raise ValueError("Canonical detections do not replay from retained source")
    coverage = document["run"]["coverage"]
    if any(coverage.get(key) != value for key, value in counts.items()):
        raise ValueError("Reported input coverage does not replay from retained source")

    events, detections, observables, _ = normalize(source, bound["parsed_detections"]["id"])
    for key, expected_rows in (
        ("events", events),
        ("detections", detections),
        ("observables", observables),
    ):
        if document[key] != expected_rows:
            raise ValueError(f"Normalized {key} do not replay from retained source")
    findings = document["findings"]
    deterministic = [f for f in findings if f["origin"] == "deterministic"]
    if deterministic != baseline_findings(detections):
        raise ValueError("Deterministic findings do not replay from retained source")
    interpretations = [f for f in findings if f["origin"] != "deterministic"]
    processed = set(coverage["ai_processed_detection_ids"])
    for finding in interpretations:
        if (
            finding["classification"] == "observed"
            or finding["review_status"] != "pending"
            or not finding["evidence_refs"]
            or not set(finding["evidence_refs"]) <= processed
        ):
            raise ValueError(
                "AI finding violates the pending-review or processed-evidence boundary"
            )

    draft = executive_markdown(document)
    draft_path = root / "executive-summary.md"
    if bool(draft) != ("executive-summary.md" in manifest) or (not draft and draft_path.exists()):
        raise ValueError("Executive draft and manifest disagree")
    if draft and draft_path.read_text(encoding="utf-8") != draft + "\n":
        raise ValueError("Executive draft does not reproduce from evidence")
    report = markdown(document)
    if (root / "report.md").read_text(encoding="utf-8") != report:
        raise ValueError("Markdown report does not reproduce from evidence")
    if "report.html" in manifest and (
        (root / "report.html").read_text(encoding="utf-8") != html_report(document, report)
    ):
        raise ValueError("HTML report does not reproduce from evidence")
    return {
        "events": len(events),
        "detections": len(detections),
        "deterministic_findings": len(deterministic),
        "pending_interpretations": len(interpretations),
        "source_sha256": digest,
        "externally_anchored": expected_source_sha256 is not None,
    }
