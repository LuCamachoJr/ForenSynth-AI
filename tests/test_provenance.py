import json

import pytest

from forensynth.cli import main, parser, run
from forensynth.evidence import sha256
from forensynth.integrity import verify_run
from forensynth.provenance import verify_provenance
from forensynth.report import html_report, markdown


@pytest.fixture
def evidence_run(input_path, tmp_path):
    return run(
        parser().parse_args(["--input", str(input_path), "--outdir", str(tmp_path), "--html"])
    )


def rehash(run_dir, name):
    path = run_dir / "manifest.json"
    manifest = json.loads(path.read_text())
    manifest[name] = sha256(run_dir / name)
    path.write_text(json.dumps(manifest))


def write_doc(run_dir, doc):
    (run_dir / "evidence.json").write_text(json.dumps(doc))
    rehash(run_dir, "evidence.json")


def test_replay_and_independent_source_digest(evidence_run, input_path, capsys):
    directory, doc = evidence_run
    result = verify_provenance(directory, sha256(input_path))
    assert result["externally_anchored"]
    assert result["events"] == len(doc["events"])
    assert result["pending_interpretations"] == 0
    assert main(["--verify-provenance", str(directory)]) == 0
    assert "manifest is unsigned" in capsys.readouterr().out
    assert main(["--verify-provenance", str(directory), "--expected-source-sha256", "f" * 64]) == 2


def test_rehash_cannot_hide_reassigned_detection(evidence_run):
    directory, doc = evidence_run
    wrong = next(
        x["id"] for x in doc["events"] if x["id"] not in doc["detections"][0]["event_refs"]
    )
    doc["detections"][0]["event_refs"] = [wrong]
    write_doc(directory, doc)
    assert verify_run(directory) > 0
    with pytest.raises(ValueError, match="Normalized detections"):
        verify_provenance(directory)


def test_rehash_cannot_hide_changed_report(evidence_run):
    directory, _ = evidence_run
    (directory / "report.md").write_text("Unsubstantiated report text")
    rehash(directory, "report.md")
    with pytest.raises(ValueError, match="Markdown report"):
        verify_provenance(directory)


def test_rehash_cannot_hide_changed_observed_claim(evidence_run):
    directory, doc = evidence_run
    doc["findings"][0]["statement"] = "The underlying activity was definitely unauthorized."
    write_doc(directory, doc)
    report = markdown(doc)
    (directory / "report.md").write_text(report)
    (directory / "report.html").write_text(html_report(doc, report))
    rehash(directory, "report.md")
    rehash(directory, "report.html")
    with pytest.raises(ValueError, match="Deterministic findings"):
        verify_provenance(directory)


def test_missing_manifest_entry_fails(evidence_run):
    directory, _ = evidence_run
    path = directory / "manifest.json"
    manifest = json.loads(path.read_text())
    del manifest["input.original"]
    path.write_text(json.dumps(manifest))
    assert verify_run(directory) > 0
    with pytest.raises(ValueError, match="requires manifest entries"):
        verify_provenance(directory)
