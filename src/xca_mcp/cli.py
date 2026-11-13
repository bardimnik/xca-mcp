"""Wrapper around the XCA command line interface.

XCA (https://github.com/chris2511/xca) supports a console mode
(``xca --no-gui ...``) since version 2.4. This module shells out to it
so an AI agent can inspect and manage an XCA key/certificate database.

Security notes:
    * The database password is never placed on the command line (it
      would be visible in ``ps``). It is handed to XCA through an
      environment variable using the ``env:`` pass-phrase syntax.
    * ``--no-gui`` is always set so no dialogs can pop up.
"""
import os
import re
import subprocess

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
PASSWORD_ENV_VAR = "XCA_MCP_PW"
DEFAULT_TIMEOUT = 180  # seconds


class XcaError(Exception):
    """XCA exited with a non-zero status."""

    def __init__(self, message: str, returncode: int):
        super().__init__(message)
        self.returncode = returncode


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences (XCA colorizes its console output)."""
    return ANSI_RE.sub("", text)


class XcaClient:
    """Runs the XCA CLI in console mode and returns cleaned output."""

    def __init__(
        self,
        binary: str = "xca",
        database: str | None = None,
        password: str | None = None,
        timeout: int = DEFAULT_TIMEOUT,
    ):
        self.binary = binary
        self.database = database
        self.password = password
        self.timeout = timeout

    # -- low level ----------------------------------------------------------

    def _base_argv(self) -> list[str]:
        argv = [self.binary, "--no-gui"]
        if self.database:
            argv += ["--database", self.database]
        if self.password:
            argv += ["--password", f"env:{PASSWORD_ENV_VAR}"]
        return argv

    def _environment(self) -> dict:
        env = dict(os.environ)
        env["XCA_NO_GUI"] = "1"
        if self.password:
            env[PASSWORD_ENV_VAR] = self.password
        return env

    def run(self, args: list[str]) -> str:
        """Run ``xca`` with the given arguments and return cleaned stdout.

        Raises XcaError when XCA exits with a non-zero status.
        """
        argv = self._base_argv() + list(args)
        try:
            proc = subprocess.run(
                argv,
                env=self._environment(),
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise XcaError(f"XCA timed out after {self.timeout}s", -1) from exc
        if proc.returncode != 0:
            message = (proc.stderr or proc.stdout or "").strip()
            raise XcaError(
                f"XCA exited with code {proc.returncode}: {message}",
                proc.returncode,
            )
        return strip_ansi(proc.stdout).rstrip()

    # -- read-only operations (audit) ----------------------------------------

    def list_items(self) -> str:
        """List all items in the database (id, type, name)."""
        return self.run(["--list-items"])

    def list_issuers(self) -> str:
        """List all CA certificates usable as issuers."""
        return self.run(["--issuers"])

    def list_curves(self) -> str:
        """List all Elliptic curves known to XCA."""
        return self.run(["--list-curves"])

    def show_item(self, item_id: str, fmt: str = "text") -> str:
        """Show an item selected by its database id.

        fmt: 'text' (OpenSSL-style dump), 'pem' (PEM; public part of
        private keys only) or 'print' (colored synopsis).
        """
        options = {"text": "--text", "pem": "--pem", "print": "--print"}
        if fmt not in options:
            raise ValueError(
                f"unknown format {fmt!r}, expected one of {sorted(options)}"
            )
        return self.run(["--select", str(item_id), options[fmt]])

    def version(self) -> str:
        """Return the XCA version string."""
        return self.run(["--version"])

    # -- write operations (management) ----------------------------------------

    def keygen(self, key_type: str, name: str | None = None) -> str:
        """Generate a new key and import it into the database.

        key_type format: '[RSA|DSA|EC]:[<size>|<curve>]', e.g.
        'RSA:4096', 'EC:prime256v1', 'Ed25519'.
        """
        args = ["--keygen", key_type]
        if name:
            args += ["--name", name]
        return self.run(args)

    def import_files(
        self, paths: list[str], names: list[str] | None = None
    ) -> str:
        """Import files (keys, certs, requests, PKCS#12, ...) into the DB."""
        args = ["--import", "--exit"]
        if names:
            args += ["--import-names", ";".join(names)]
        return self.run(args + list(paths))

    def crlgen(self, issuer: str, name: str | None = None) -> str:
        """Generate a CRL for the CA identified by name or database id."""
        args = ["--crlgen", issuer]
        if name:
            args += ["--name", name]
        return self.run(args)

    # -- requires the upstream patch (feature/cli-revoke-signreq) ------------

    def revoke(self, item: str, reason: str | None = None) -> str:
        """Revoke the certificate identified by name or database id.

        reason: one of the XCA revocation reasons, e.g. 'Superseded',
        'Key Compromise', 'Cessation Of Operation'.
        """
        args = ["--revoke", item]
        if reason:
            args += ["--reason", reason]
        return self.run(args)

    def unrevoke(self, item: str) -> str:
        """Remove the revocation of the certificate identified by
        name or database id."""
        return self.run(["--unrevoke", item])

    def sign_request(
        self,
        request: str,
        signer: str,
        name: str | None = None,
        days: int | None = None,
        hash_algo: str | None = None,
        copy_req_ext: bool = False,
    ) -> str:
        """Sign a PKCS#10 request with a CA and store the certificate.

        request and signer are identified by name or database id.
        """
        args = ["--sign-req", request, "--signer", signer]
        if name:
            args += ["--name", name]
        if days:
            args += ["--days", str(days)]
        if hash_algo:
            args += ["--hash", hash_algo]
        if copy_req_ext:
            args.append("--copy-req-ext")
        return self.run(args)
