"""Wrapper around the XCA command line interface.

XCA (https://github.com/chris2511/xca) supports a console mode
(``xca --no-gui ...``) since version 2.4. This module shells out to it
so an AI agent can inspect and manage an XCA key/certificate database.

Security notes:
    * The database password is never placed on the command line (it
      would be visible in ``ps``). It is handed to XCA through an
      environment variable using the ``env:`` pass-phrase syntax.
    * ``XCA_NO_GUI=1`` is always set so no dialogs can pop up, and the
      child's stdin is connected to /dev/null so interactive prompts
      fail fast instead of hanging or stealing MCP transport bytes.

XCA quirks respected here:
    * XCA can exit with status 0 after printing an error to stdout
      (e.g. a partial import), so successful-looking output is scanned
      for ``Error:`` lines.
    * Importing several files that contain private keys in ONE XCA
      invocation fails on the second key. Files are therefore imported
      one CLI invocation per file.
"""
import os
import re
import subprocess

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
PASSWORD_ENV_VAR = "XCA_MCP_PW"
DEFAULT_TIMEOUT = 180  # seconds


class XcaError(Exception):
    """XCA exited with a non-zero status or reported an error."""

    def __init__(self, message: str, returncode: int):
        super().__init__(message)
        self.returncode = returncode


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences (XCA colorizes its console output)."""
    return ANSI_RE.sub("", text)


def _no_dash(value: str) -> str:
    """Reject user-supplied values that could be parsed as CLI options.

    A leading dash would let a tool argument switch XCA options like
    ``--database=`` or ``--index=`` on.
    """
    if value.startswith("-"):
        raise ValueError(
            f"argument {value!r} must not start with '-'"
        )
    return value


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
        argv = [self.binary]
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

        Raises XcaError when XCA exits with a non-zero status or when
        successful-looking output contains an ``Error:`` line.
        """
        argv = self._base_argv() + list(args)
        try:
            proc = subprocess.run(
                argv,
                env=self._environment(),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise XcaError(f"XCA timed out after {self.timeout}s", -1) from exc
        output = strip_ansi(proc.stdout)
        if proc.returncode != 0:
            message = (proc.stderr or proc.stdout or "").strip()
            raise XcaError(
                f"XCA exited with code {proc.returncode}: {message}",
                proc.returncode,
            )
        errors = "\n".join(
            line for line in output.splitlines() if line.startswith("Error:")
        )
        if errors:
            # XCA sometimes exits 0 after printing an error to stdout
            # (e.g. a partially failed import).
            raise XcaError(errors, proc.returncode)
        return output.rstrip()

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
        return self.run(["--select", _no_dash(str(item_id)), options[fmt]])

    def version(self) -> str:
        """Return the XCA version string."""
        return self.run(["--version"])

    # -- write operations (management) ----------------------------------------

    def keygen(self, key_type: str, name: str | None = None) -> str:
        """Generate a new key and import it into the database.

        key_type format: '[RSA|DSA|EC]:[<size>|<curve>]', e.g.
        'RSA:4096', 'EC:prime256v1', 'Ed25519'.
        """
        args = ["--keygen", _no_dash(key_type)]
        if name:
            args += ["--name", _no_dash(name)]
        return self.run(args)

    def import_files(
        self, paths: list[str], names: list[str] | None = None
    ) -> str:
        """Import files (keys, certs, requests, PKCS#12, ...) into the DB.

        XCA fails on the second private key within one invocation, so
        every path is imported with its own CLI invocation.

        names: optional internal names, one entry per path (an entry
        may itself contain ';' separated names, one per item found in
        that file). len(names) must equal len(paths) when given.

        Raises XcaError naming the file on failure.
        """
        if not paths:
            raise ValueError("no files to import")
        if names is not None and len(names) != len(paths):
            raise ValueError(
                f"len(names) ({len(names)}) must match len(paths) "
                f"({len(paths)})"
            )
        outputs = []
        for i, path in enumerate(paths):
            _no_dash(path)
            args = ["--import", "--exit"]
            if names is not None:
                args += ["--import-names", names[i]]
            args.append(path)
            try:
                outputs.append(self.run(args))
            except XcaError as exc:
                raise XcaError(
                    f"Import of {path!r} failed: {exc}", exc.returncode
                ) from exc
        return "\n".join(o for o in outputs if o)

    @staticmethod
    def _pss_args(pss: bool, pss_saltlen: int | None) -> list[str]:
        if pss_saltlen is not None and not pss:
            raise ValueError("--pss-saltlen requires --pss")
        if pss_saltlen is not None and pss_saltlen < 0:
            raise ValueError(f"invalid --pss-saltlen: {pss_saltlen}")
        args: list[str] = []
        if pss:
            args.append("--pss")
            if pss_saltlen is not None:
                args += ["--pss-saltlen", str(pss_saltlen)]
        return args

    def crlgen(self, issuer: str, name: str | None = None,
               pss: bool = False, pss_saltlen: int | None = None) -> str:
        """Generate a CRL for the CA identified by name or database id."""
        args = ["--crlgen", _no_dash(issuer)]
        if name:
            args += ["--name", _no_dash(name)]
        args += self._pss_args(pss, pss_saltlen)
        return self.run(args)

    # -- merged upstream 2026-11-15 (PR #745) --------------------------------

    def revoke(self, item: str, reason: str | None = None) -> str:
        """Revoke the certificate identified by name or database id.

        reason: one of the XCA revocation reasons, e.g. 'Superseded',
        'Key Compromise', 'Cessation Of Operation'.
        """
        args = ["--revoke", _no_dash(item)]
        if reason:
            args += ["--reason", _no_dash(reason)]
        return self.run(args)

    def export_ssh(self, key: str, private: bool = False,
                   file: str | None = None) -> str:
        """Export an SSH2 key (RSA, DSA, EC P-256/P-384, Ed25519).

        Public keys go to stdout unless `file` is given. Private keys
        are never printed: `file` is required with private=True.
        """
        if private and not file:
            raise ValueError("private SSH export requires a file")
        args = ["--ssh-export", _no_dash(key)]
        if private:
            args.append("--ssh-private")
        if file:
            args += ["--ssh-file", _no_dash(file)]
        return self.run(args)

    def unrevoke(self, item: str) -> str:
        """Remove the revocation of the certificate identified by
        name or database id."""
        return self.run(["--unrevoke", _no_dash(item)])

    def sign_request(
        self,
        request: str,
        signer: str,
        name: str | None = None,
        days: int | None = None,
        hash_algo: str | None = None,
        copy_req_ext: bool = False,
        pss: bool = False,
        pss_saltlen: int | None = None,
    ) -> str:
        """Sign a PKCS#10 request with a CA and store the certificate.

        request and signer are identified by name or database id.
        """
        args = ["--sign-req", _no_dash(request), "--signer", _no_dash(signer)]
        if name:
            args += ["--name", _no_dash(name)]
        if days is not None:
            if days < 1:
                raise ValueError(f"invalid --days: {days}")
            args += ["--days", str(days)]
        if hash_algo:
            args += ["--hash", _no_dash(hash_algo)]
        if copy_req_ext:
            args.append("--copy-req-ext")
        args += self._pss_args(pss, pss_saltlen)
        return self.run(args)
