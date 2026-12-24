import pytest
from codefence.project_profile import build_profile
from codefence.config import CodeFenceConfig


@pytest.mark.parametrize("files, declaration, expected", [
    ({"index.html": "<h1>Portfolio</h1>"}, {}, "static-site"),
    ({"requirements.txt": "fastapi\n", "main.py": "from fastapi import FastAPI\napp=FastAPI()\n"}, {}, "api"),
    ({"Dockerfile": "FROM scratch", "shop.py": "cart = []"}, {"type": "web-app", "workload": "high"}, "web-app"),
    ({"records.py": "patient_id = 1"}, {"type": "api", "data_sensitivity": "regulated"}, "api"),
])
def test_context_facts(tmp_path, files, declaration, expected):
    for path, content in files.items():
        (tmp_path / path).write_text(content)
    cfg = CodeFenceConfig(str(tmp_path), raw={"project": declaration})
    facts = build_profile(str(tmp_path), cfg).to_dict()["facts"]
    assert facts["type"]["value"] == expected
    for key, item in facts.items():
        if key in declaration:
            assert item["origin"] == "declared" and item["value"] == declaration[key]
        if item["value"] is None:
            assert item["origin"] == "ASSUMPTION" and item["confidence"] == "unknown"
        else:
            assert item["confidence"] in {"medium", "high"} and item["evidence"]
    assert facts["criticality"]["value"] is None
    if "Dockerfile" in files:
        assert facts["deployment"]["value"] == "containers"
