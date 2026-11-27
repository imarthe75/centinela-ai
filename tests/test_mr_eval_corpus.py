"""Corpus de MRs reales para medir la revisión con IA: solo cuentan los casos etiquetados y una métrica sin datos no es 100 %."""
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_only_labelled_cases_are_evaluated(tmp_path):
    ev = _load("eval_mr_ai_review")
    cases = [
        {"id": "a!1", "expect_bug": True, "expected_file": "x.py", "expected_lines": [3], "added": {"x.py": [3]}, "files": {}, "changes": []},
        {"id": "a!2", "expect_bug": False, "added": {}, "files": {}, "changes": []},
        {"id": "a!3", "expect_bug": None, "added": {}, "files": {}, "changes": []},
        {"id": "a!4", "expect_bug": True, "expected_file": None, "expected_lines": [], "added": {}, "files": {}, "changes": []},
    ]
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"source": "grupo/proyecto (primary)", "cases": cases}))
    loaded = ev.load_corpus(str(p))
    assert [c["id"] for c in loaded["cases"]] == ["a!1", "a!2"]
    assert loaded["unlabeled"] == ["a!3", "a!4"]
    assert loaded["cases"][0]["added"] == {"x.py": {3}} and loaded["cases"][0]["expected_lines"] == {3}


def test_metrics_without_cases_are_undefined_not_100():
    ev = _load("eval_mr_ai_review")
    rep = ev.evaluate_live([])
    assert rep["precision"] is None and rep["recall"] is None and rep["f1"] is None


class _Resp:
    def __init__(self, status, content=b""):
        self.status_code, self.content = status, content


class _FakeReviewer:
    """GitLab simulado (solo en esta prueba): un MR con un archivo de código, uno binario y uno borrado."""

    def get_mr(self, project, iid):
        return {"title": "fix: x", "web_url": "http://gitlab/x", "diff_refs": {"head_sha": "abc"}}

    def get_mr_changes(self, project, iid):
        return {"changes": [
            {"new_path": "src/a.py", "diff": "@@ -1,2 +1,3 @@\n a = 1\n+b = 2\n c = 3\n"},
            {"new_path": "img/logo.png", "diff": "Binary files differ"},
            {"new_path": "old.py", "deleted_file": True, "diff": "@@ -1 +0,0 @@\n-x\n"},
        ]}

    def _api(self, method, path, **kw):
        assert method == "GET" and kw["params"]["ref"] == "abc"
        return _Resp(200, b"a = 1\nb = 2\nc = 3\n") if "src%2Fa.py" in path else _Resp(200, b"\x89PNG\0\0")


def test_build_case_reads_real_files_and_leaves_labels_empty():
    b = _load("build_mr_eval_corpus")
    case = b.build_case(_FakeReviewer(), "grupo/proyecto", 7)
    assert case["id"] == "grupo/proyecto!7" and list(case["files"]) == ["src/a.py"]
    assert case["added"] == {"src/a.py": [2]}
    assert case["expect_bug"] is None and case["labeled_by"] is None


def test_corpus_with_client_code_cannot_be_written_inside_the_repo(tmp_path, monkeypatch):
    b = _load("build_mr_eval_corpus")
    monkeypatch.setattr(b, "MRReviewer", lambda instance=None: _FakeReviewer())
    with pytest.raises(SystemExit):
        b.main(["--project", "grupo/proyecto", "--mr", "7", "--out", str(ROOT / "docs" / "corpus.json")])
    assert not (ROOT / "docs" / "corpus.json").exists()
