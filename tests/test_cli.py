"""Tests for the XCA CLI wrapper (xca_mcp.cli)."""
import subprocess

import pytest

from xca_mcp.cli import XcaClient, XcaError, strip_ansi


def fake_run(monkeypatch, rc=0, stdout="", stderr=""):
    """Replace xca_mcp.cli.subprocess.run with a recorder."""
    captured = {}

    def _run(argv, **kwargs):
        captured["argv"] = list(argv)
        captured["kwargs"] = dict(kwargs)
        captured["env"] = dict(kwargs.get("env") or {})
        return subprocess.CompletedProcess(argv, rc, stdout=stdout, stderr=stderr)

    monkeypatch.setattr("xca_mcp.cli.subprocess.run", _run)
    return captured


def make_client(**kw):
    defaults = dict(binary="xca", database="/tmp/ca.xdb", password="s3cret")
    defaults.update(kw)
    return XcaClient(**defaults)


# --- ANSI stripping -------------------------------------------------------

def test_strip_ansi_removes_color_codes():
    assert strip_ansi("\x1b[33m 000 \x1b[91mWarning\x1b[0m ok") == " 000 Warning ok"


def test_list_items_output_is_stripped_of_ansi_and_newlines(monkeypatch):
    fake_run(monkeypatch, stdout="\x1b[33m   42 \x1b[0m\x1b[32mKey  \x1b[0m MyKey\n")
    out = make_client().list_items()
    assert out == "   42 Key   MyKey"


# --- Command construction --------------------------------------------------

def test_list_items_builds_command(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().list_items()
    argv = c["argv"]
    assert argv[0] == "xca"
    assert "--database" in argv and "/tmp/ca.xdb" in argv
    assert "--list-items" in argv


def test_console_mode_via_env_not_argv(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().list_items()
    assert c["env"]["XCA_NO_GUI"] == "1"
    assert "--no-gui" not in c["argv"]


def test_child_stdin_is_devnull(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().list_items()
    assert c["kwargs"]["stdin"] == subprocess.DEVNULL


def test_password_passed_via_env_not_argv(monkeypatch):
    c = fake_run(monkeypatch)
    make_client(password="topsecret").list_items()
    joined = " ".join(c["argv"])
    assert "topsecret" not in joined, "password must never leak into argv"
    assert "--password" in joined and "env:XCA_MCP_PW" in joined
    assert c["env"]["XCA_MCP_PW"] == "topsecret"


def test_no_database_and_password_options_when_unset(monkeypatch):
    c = fake_run(monkeypatch)
    XcaClient(binary="xca", database=None, password=None).list_items()
    argv = c["argv"]
    assert "--database" not in argv
    assert "--password" not in argv


def test_timeout_is_passed_to_subprocess(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().list_items()
    assert c["kwargs"]["timeout"] > 0


# --- Error handling ---------------------------------------------------------

def test_nonzero_exit_raises_xca_error_with_stderr(monkeypatch):
    fake_run(monkeypatch, rc=1, stderr="Error: password wrong\n")
    with pytest.raises(XcaError) as exc:
        make_client().list_items()
    assert "password wrong" in str(exc.value)
    assert exc.value.returncode == 1


# --- Tools ------------------------------------------------------------------

def test_keygen_command(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().keygen("RSA:2048", name="web-key")
    argv = c["argv"]
    assert argv[argv.index("--keygen") + 1] == "RSA:2048"
    assert argv[argv.index("--name") + 1] == "web-key"


def test_keygen_without_name_omits_name_option(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().keygen("EC:prime256v1")
    assert "--name" not in c["argv"]


def test_import_files_one_invocation_per_file(monkeypatch):
    calls = []

    def _run(argv, **kwargs):
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr("xca_mcp.cli.subprocess.run", _run)
    make_client().import_files(["/a.pem", "/b.p12"], names=["a", "b"])
    assert len(calls) == 2, "one CLI invocation per file (XCA multi-key quirk)"
    assert calls[0][-1] == "/a.pem"
    assert calls[1][-1] == "/b.p12"
    assert calls[0][calls[0].index("--import-names") + 1] == "a"
    assert calls[1][calls[1].index("--import-names") + 1] == "b"
    for argv in calls:
        assert argv.index("--import") < argv.index(
            "--import-names"
        ) or "--import-names" not in argv
        assert argv.index("--import") < len(argv) - 1


def test_import_files_without_names(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().import_files(["/a.pem"])
    assert "--import-names" not in c["argv"]


def test_import_files_names_must_match_paths():
    with pytest.raises(ValueError):
        make_client().import_files(["/a.pem", "/b.pem"], names=["a"])


def test_import_files_rejects_empty_paths():
    with pytest.raises(ValueError):
        make_client().import_files([])


def test_import_failure_names_the_file(monkeypatch):
    fake_run(monkeypatch, rc=1, stderr="Error: password wrong\n")
    with pytest.raises(XcaError) as exc:
        make_client().import_files(["/a.pem", "/b.pem"])
    assert "/a.pem" in str(exc.value)


def test_error_marker_in_stdout_raises_even_with_rc0(monkeypatch):
    fake_run(
        monkeypatch,
        stdout="\nError: The following error occurred:\n"
               "Please enter the database password\n",
    )
    with pytest.raises(XcaError) as exc:
        make_client().import_files(["/a.pem"])
    assert "The following error occurred" in str(exc.value)
    assert exc.value.returncode == 0


def test_error_marker_not_confused_with_data_lines(monkeypatch):
    fake_run(
        monkeypatch,
        stdout="\x1b[33m   42 \x1b[0m\x1b[32mKey  \x1b[0m name 'Error:'\n",
    )
    assert "name 'Error:'" in make_client().list_items()


def test_user_args_must_not_start_with_dash(monkeypatch):
    fake_run(monkeypatch)
    c = make_client()
    with pytest.raises(ValueError):
        c.keygen("--index=/tmp/pwn")
    with pytest.raises(ValueError):
        c.revoke("--database=/other.xdb")
    with pytest.raises(ValueError):
        c.crlgen("-ca")
    with pytest.raises(ValueError):
        c.show_item("-1")
    with pytest.raises(ValueError):
        c.import_files(["-weird.pem"])
    with pytest.raises(ValueError):
        c.sign_request("9", "--hierarchy=/tmp/pwn")


def test_timeout_raises_xca_error(monkeypatch):
    def _run(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 180)

    monkeypatch.setattr("xca_mcp.cli.subprocess.run", _run)
    with pytest.raises(XcaError) as exc:
        make_client().list_items()
    assert exc.value.returncode == -1


def test_show_item_text(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().show_item("42", fmt="text")
    assert c["argv"][-3:] == ["--select", "42", "--text"]


def test_show_item_pem(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().show_item("7", fmt="pem")
    assert c["argv"][-3:] == ["--select", "7", "--pem"]


def test_show_item_print(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().show_item("7", fmt="print")
    assert c["argv"][-3:] == ["--select", "7", "--print"]


def test_show_item_rejects_unknown_format():
    with pytest.raises(ValueError):
        make_client().show_item("7", fmt="json")


def test_crlgen_command(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().crlgen("Root CA", name="crl-nov")
    argv = c["argv"]
    assert argv[argv.index("--crlgen") + 1] == "Root CA"
    assert argv[argv.index("--name") + 1] == "crl-nov"


def test_revoke_command_with_reason(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().revoke("42", reason="Superseded")
    argv = c["argv"]
    assert argv[argv.index("--revoke") + 1] == "42"
    assert argv[argv.index("--reason") + 1] == "Superseded"


def test_revoke_command_without_reason(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().revoke("42")
    argv = c["argv"]
    assert argv[argv.index("--revoke") + 1] == "42"
    assert "--reason" not in argv


def test_unrevoke_command(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().unrevoke("42")
    assert c["argv"][c["argv"].index("--unrevoke") + 1] == "42"


def test_sign_request_full(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().sign_request(
        "9", "Test IntermediateCA",
        name="web-cert", days=90, hash_algo="sha256", copy_req_ext=True,
    )
    argv = c["argv"]
    assert argv[argv.index("--sign-req") + 1] == "9"
    assert argv[argv.index("--signer") + 1] == "Test IntermediateCA"
    assert argv[argv.index("--name") + 1] == "web-cert"
    assert argv[argv.index("--days") + 1] == "90"
    assert argv[argv.index("--hash") + 1] == "sha256"
    assert "--copy-req-ext" in argv


def test_crlgen_pss_with_saltlen(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().crlgen("Root CA", pss=True, pss_saltlen=32)
    argv = c["argv"]
    assert "--pss" in argv
    assert argv[argv.index("--pss-saltlen") + 1] == "32"


def test_crlgen_pss_default_saltlen(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().crlgen("Root CA", pss=True)
    assert "--pss" in c["argv"]
    assert "--pss-saltlen" not in c["argv"]


def test_crlgen_without_pss_omits_pss_options(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().crlgen("Root CA")
    assert "--pss" not in c["argv"]
    assert "--pss-saltlen" not in c["argv"]


def test_pss_saltlen_without_pss_rejected():
    with pytest.raises(ValueError):
        make_client().crlgen("Root CA", pss_saltlen=32)
    with pytest.raises(ValueError):
        make_client().sign_request("9", "CA", pss_saltlen=32)


def test_pss_negative_saltlen_rejected():
    with pytest.raises(ValueError):
        make_client().crlgen("Root CA", pss=True, pss_saltlen=-1)
    with pytest.raises(ValueError):
        make_client().sign_request("9", "CA", pss=True, pss_saltlen=-1)


def test_sign_request_pss(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().sign_request("9", "Test IntermediateCA", pss=True)
    assert "--pss" in c["argv"]
    assert "--pss-saltlen" not in c["argv"]


def test_sign_request_pss_with_saltlen(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().sign_request(
        "9", "Test IntermediateCA", pss=True, pss_saltlen=20)
    argv = c["argv"]
    assert "--pss" in argv
    assert argv[argv.index("--pss-saltlen") + 1] == "20"


def test_sign_request_minimal(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().sign_request("9", "Test IntermediateCA")
    argv = c["argv"]
    assert argv[argv.index("--sign-req") + 1] == "9"
    assert argv[argv.index("--signer") + 1] == "Test IntermediateCA"
    for absent in ("--name", "--days", "--hash", "--copy-req-ext"):
        assert absent not in argv


def test_version_command(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().version()
    assert "--version" in c["argv"]


def test_export_ssh_public_to_stdout(monkeypatch):
    c = fake_run(monkeypatch, stdout="ssh-rsa AAA...\n")
    out = make_client().export_ssh("mykey")
    argv = c["argv"]
    assert argv[argv.index("--ssh-export") + 1] == "mykey"
    assert "--ssh-private" not in argv
    assert "--ssh-file" not in argv
    assert out == "ssh-rsa AAA..."


def test_export_ssh_public_to_file(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().export_ssh("mykey", file="/tmp/mykey.pub")
    argv = c["argv"]
    assert argv[argv.index("--ssh-file") + 1] == "/tmp/mykey.pub"
    assert "--ssh-private" not in argv


def test_export_ssh_private_to_file(monkeypatch):
    c = fake_run(monkeypatch)
    make_client().export_ssh("mykey", private=True, file="/tmp/mykey")
    argv = c["argv"]
    assert "--ssh-private" in argv
    assert argv[argv.index("--ssh-file") + 1] == "/tmp/mykey"


def test_export_ssh_private_without_file_rejected():
    with pytest.raises(ValueError):
        make_client().export_ssh("mykey", private=True)


def test_export_ssh_dash_key_rejected():
    with pytest.raises(ValueError):
        make_client().export_ssh("--database=/etc/passwd")


def test_sign_request_non_positive_days_rejected():
    with pytest.raises(ValueError):
        make_client().sign_request("9", "CA", days=0)
    with pytest.raises(ValueError):
        make_client().sign_request("9", "CA", days=-1)
