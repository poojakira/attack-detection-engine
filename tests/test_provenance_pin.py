"""Evidence reports must name the same core pin as the installation manifests."""

from pathlib import Path

import pytest

from detection_engine.platform.provenance import CORE_REVISION


@pytest.mark.parametrize(
    "filename", ["requirements.txt", "requirements.lock", "pyproject.toml"]
)
def test_declared_core_revision(filename):
    text = (Path(__file__).resolve().parents[1] / filename).read_text(encoding="utf-8")
    marker = "attack-v19-core @ git+https://github.com/poojakira/attack-v19-core.git@"
    lines = [line.strip().strip('",') for line in text.splitlines() if marker in line]
    assert lines == [marker + CORE_REVISION]
