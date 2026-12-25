"""Build the static GitHub Pages bundle into _site/ with subpath-safe relative URLs."""

from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parent.parent


def build_site(output_dir: Path | None = None) -> Path:
    dest = Path(output_dir) if output_dir else ROOT / "_site"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    data_dir = dest / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    # Copy frontend assets
    for name in ("workbench.css", "workbench.js", "engine.js", "favicon.svg"):
        shutil.copy2(ROOT / "static" / name, dest / name)

    # Rewrite /static/ absolute URLs to relative ./ for GitHub Pages project subpaths
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    html = html.replace('"/static/', '"./').replace("'/static/", "'./")
    (dest / "index.html").write_text(html, encoding="utf-8")

    # Copy runtime model & Unicode confusables data needed by static/engine.js
    shutil.copy2(ROOT / "app" / "url_model.json", data_dir / "url_model.json")
    shutil.copy2(ROOT / "app" / "confusables-18.json", data_dir / "confusables-18.json")
    (dest / ".nojekyll").write_text("", encoding="utf-8")
    return dest


if __name__ == "__main__":
    built = build_site()
    print(f"Built GitHub Pages static site at {built}")
