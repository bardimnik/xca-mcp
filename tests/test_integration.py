"""Integration tests against a real xca binary when one is available."""
import shutil

import pytest

pytestmark = pytest.mark.skipif(
    shutil.which("xca") is None, reason="xca binary not installed"
)


def test_version_and_curves_read_only():
    from xca_mcp.cli import XcaClient

    c = XcaClient()
    assert "Version" in c.version()
    curves = c.list_curves()
    assert curves.strip(), "curve list must not be empty"
