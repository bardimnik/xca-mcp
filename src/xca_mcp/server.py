"""MCP server exposing XCA operations as tools.

Run with: ``xca-mcp`` (stdio transport) after configuring the database
and password through environment variables:

    XCA_MCP_BINARY    path to the xca binary (default: xca)
    XCA_MCP_DATABASE  path to the .xdb database file (optional:
                      XCA uses its default database otherwise)
    XCA_MCP_PASSWORD  database password (optional)
"""
import os
from functools import wraps

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from .cli import XcaClient, XcaError

DB_LIMITATION = (
    "Note: revocation and CSR signing need --revoke, --unrevoke and "
    "--sign-req, merged upstream in chris2511/xca on 2026-11-15 "
    "(pull request #745). Stock XCA >= 2.9 only offers keygen, import "
    "and crlgen on the command line; the revoked/sign tools then fail "
    "with a clear error."
)


def tool_errors(fn):
    """Turn XcaClient failures into ToolError so the agent sees the
    actual XCA message instead of a generic 'Error executing tool'."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (XcaError, ValueError) as exc:
            raise ToolError(f"xca-mcp: {exc}") from exc

    return wrapper


def create_server(client: XcaClient | None = None, **client_kwargs) -> MCPServer:
    """Create an MCPServer with all XCA tools registered.

    A client can be passed directly (useful for tests); otherwise one
    is built from client_kwargs.
    """
    client = client or XcaClient(**client_kwargs)
    server = MCPServer(
        "xca-mcp",
        instructions=(
            "Tools for the XCA certificate and key management application. "
            "Read-only tools list and inspect items; write tools generate "
            "keys, import items and create CRLs. Item ids shown by "
            "xca_list_items can be used with xca_get_item. "
            + DB_LIMITATION
        ),
    )

    # -- read-only (audit) ---------------------------------------------------

    @server.tool()
    @tool_errors
    def xca_list_items() -> str:
        """List all items in the XCA database: id, type (Key, Cert, Req,
        CRL, Temp) and internal name. Use the id with xca_get_item."""
        return client.list_items()

    @server.tool()
    @tool_errors
    def xca_list_issuers() -> str:
        """List all CA certificates that can act as issuers (have a
        private key and CA:TRUE basic constraint)."""
        return client.list_issuers()

    @server.tool()
    @tool_errors
    def xca_list_curves() -> str:
        """List all Elliptic curves known to XCA (usable in key types
        like 'EC:<curve>')."""
        return client.list_curves()

    @server.tool()
    @tool_errors
    def xca_get_item(item_id: str, fmt: str = "text") -> str:
        """Show a database item selected by id.

        Args:
            item_id: numeric id as shown by xca_list_items.
            fmt: 'text' (OpenSSL-style dump), 'pem' (PEM representation;
                private keys are shown public-part-only) or 'print'
                (short synopsis).
        """
        return client.show_item(item_id, fmt)

    @server.tool()
    @tool_errors
    def xca_version() -> str:
        """Return the XCA version."""
        return client.version()

    # -- write (management) ---------------------------------------------------

    @server.tool()
    @tool_errors
    def xca_keygen(key_type: str, name: str | None = None) -> str:
        """Generate a new key and import it into the database.

        Args:
            key_type: '[RSA|DSA|EC]:[<size>|<curve>]', e.g. 'RSA:4096',
                'EC:prime256v1', 'Ed25519'. Run xca_list_curves for
                supported curves.
            name: optional internal name for the new key.
        """
        return client.keygen(key_type, name)

    @server.tool()
    @tool_errors
    def xca_import_files(paths: list[str], names: list[str] | None = None) -> str:
        """Import files into the database: PEM/DER certificates, keys,
        PKCS#10 requests, PKCS#12 bundles, CRLs. Each file is imported
        with its own XCA invocation (XCA fails on the second private
        key within one invocation), so per-file failures are reported
        individually.

        Args:
            paths: file paths to import.
            names: optional internal names, exactly one entry per path
                (an entry may contain ';' separated names, one per item
                found in that file).
        """
        return client.import_files(paths, names)

    @server.tool()
    @tool_errors
    def xca_crlgen(
        issuer: str,
        name: str | None = None,
        pss: bool = False,
        pss_saltlen: int | None = None,
    ) -> str:
        """Generate a certificate revocation list (CRL) for a CA.

        Args:
            issuer: internal name or database id of the issuer
                certificate.
            name: optional internal name of the new CRL.
            pss: sign with RSA-PSS instead of PKCS#1 v1.5 (RSA keys
                only).
            pss_saltlen: salt length in bytes for RSA-PSS; default is
                the digest length. Requires pss=True.
        """
        return client.crlgen(issuer, name, pss, pss_saltlen)

    # -- merged upstream 2026-11-15 (PR #745) --------------------------------

    @server.tool()
    @tool_errors
    def xca_revoke(item: str, reason: str | None = None) -> str:
        """Revoke a certificate in the database.

        Args:
            item: internal name or database id of the certificate.
            reason: optional revocation reason, e.g. 'Superseded',
                'Key Compromise', 'Cessation Of Operation',
                'Certificate Hold'.
        """
        return client.revoke(item, reason)

    @server.tool()
    @tool_errors
    def xca_export_ssh(
        key: str,
        private: bool = False,
        file: str | None = None,
    ) -> str:
        """Export an SSH2 key (RSA, DSA, EC P-256/P-384, Ed25519).

        Args:
            key: internal name or database id of the key.
            private: export the private key instead of the public one.
                Private keys are never printed to stdout.
            file: write to this file instead of returning the key
                as text. Required when private=True.
        """
        return client.export_ssh(key, private, file)

    @server.tool()
    @tool_errors
    def xca_unrevoke(item: str) -> str:
        """Remove the revocation of a certificate (undo xca_revoke).

        Args:
            item: internal name or database id of the certificate.
        """
        return client.unrevoke(item)

    @server.tool()
    @tool_errors
    def xca_sign_request(
        request: str,
        signer: str,
        name: str | None = None,
        days: int | None = None,
        hash_algo: str | None = None,
        copy_req_ext: bool = False,
        pss: bool = False,
        pss_saltlen: int | None = None,
    ) -> str:
        """Sign a PKCS#10 certificate request (CSR) with a CA.

        Args:
            request: internal name or database id of the CSR.
            signer: internal name or database id of the CA certificate
                (must have a private key and CA:TRUE).
            name: optional internal name of the new certificate.
            days: optional validity in days (default 365).
            hash_algo: optional signature hash algorithm (e.g. sha256).
            copy_req_ext: copy the X.509 extensions of the request into
                the new certificate.
            pss: sign with RSA-PSS instead of PKCS#1 v1.5 (RSA keys
                only).
            pss_saltlen: salt length in bytes for RSA-PSS; default is
                the digest length. Requires pss=True.
        """
        return client.sign_request(
            request, signer, name, days, hash_algo, copy_req_ext,
            pss, pss_saltlen,
        )

    return server


def main() -> None:
    """Console entry point: build the server from env config and run stdio."""
    client = XcaClient(
        binary=os.environ.get("XCA_MCP_BINARY", "xca"),
        database=os.environ.get("XCA_MCP_DATABASE") or None,
        password=os.environ.get("XCA_MCP_PASSWORD") or None,
    )
    server = create_server(client)
    server.run()  # stdio transport
