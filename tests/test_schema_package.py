"""Verify the public contract is available with only the packaged schema files."""

import json
from pathlib import Path
import shlex
import shutil

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "schemas/v2/scan-response.schema.json"


def test_schema_in_runtime_image(client, tmp_path, monkeypatch):
    import main

    # Recreate the Dockerfile's local schema COPY steps in an empty app root.
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    for line in (ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines():
        if not line.startswith("COPY schemas/"):
            continue
        _, source, target = shlex.split(line)
        dst = (app_dir / target).resolve()
        assert dst.is_relative_to(app_dir)
        if (ROOT / source).is_dir():
            shutil.copytree(ROOT / source, dst, dirs_exist_ok=True)
        else:
            if target.endswith("/"):
                dst /= Path(source).name
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / source, dst)

    # The source checkout contains the contract even if the image omits it.
    monkeypatch.setattr(main, "__file__", str(app_dir / "main.py"))
    response = client.get("/" + SCHEMA)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    assert response.json() == json.loads((ROOT / SCHEMA).read_text(encoding="utf-8"))
