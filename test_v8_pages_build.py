from pathlib import Path
import json


def test_build_pages_creates_subpath_safe_static_bundle(tmp_path):
    from scripts.build_pages import build_site

    out = tmp_path / "_site"
    build_site(out)
    required = [
        "index.html",
        ".nojekyll",
        "workbench.css",
        "workbench.js",
        "engine.js",
        "data/url_model.json",
        "data/confusables-18.json",
    ]
    for rel in required:
        assert (out / rel).is_file(), f"Missing {rel}"

    html = (out / "index.html").read_text(encoding="utf-8")
    assert "/static/" not in html
    assert "./workbench.css" in html
    assert "./workbench.js" in html

    model = json.loads((out / "data/url_model.json").read_text(encoding="utf-8"))
    assert len(model["features"]) == 15
    assert not list(out.rglob(".env*"))
    assert not list(out.rglob("*.py"))


def test_vercel_files_removed():
    root = Path(__file__).resolve().parent
    assert not (root / "vercel.json").exists()
    assert not (root / ".vercelignore").exists()
    assert (root / ".github/workflows/pages.yml").is_file()
    assert (root / ".devcontainer/devcontainer.json").is_file()
