"""web_verify.py -- web.verify: the web_deploy_evidence an MCP-only agent can get (ENC-TSK-T66-0S, lane D gap G2).

The deploy-success gate of a web_deploy task wants ``web_deploy_evidence`` {url, http_status 200, checked_at} and
only checks its shape ("does NOT re-fetch the URL"). Before this verb an agent with only the MCP had no way to
obtain the three values honestly. This verb makes the request itself, from the checkout service, and returns
exactly those three values.

What it will fetch is narrow on purpose, because it is a server making a request the caller chose:

* https only, port 443 only, no userinfo, ASCII only (no control characters, no spaces), at most 2000 characters;
* the host must be registered on one of the task's OWN components: ``component_address`` of a component whose
  ``component_address_class`` is ``https_url``. An exact host match, no subdomains, no other component's host. A task
  whose components have no such address is refused with a message that says so;
* the name is resolved here, every answer must be a global address (no private, loopback, link-local, CGNAT,
  multicast, reserved or unspecified address, and no IPv4-mapped form of one), and the connection is then made to
  the address that was checked, not to a second lookup, so a rebinding name cannot change the answer;
* one GET with a short timeout and a small read cap (the status line and headers only, then the connection is
  closed). No redirect is followed: a 3xx comes back as a 3xx, which the gate will not accept as a 200. The only
  request headers are Host, a fixed User-Agent, Accept and Connection; the caller sends none of its own;
* the answer carries only ``url``, ``http_status`` and ``checked_at``. No header, no body, no certificate detail.

The caller checks are those of the desk verbs: a server-minted session (an ENC-SES id) with a valid Session Claim ID
that holds the active checkout on the task. Nothing here writes anything.

Every outside touch is passed in (``Deps``), so the tests run with no network, no DNS and no AWS.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

VERB = "web_verify"
SESSION_RE = re.compile(r"^ENC-SES-[A-Z0-9]{2,}$")
MAX_URL_CHARS = 2000
CONNECT_TIMEOUT_S = 4.0
READ_TIMEOUT_S = 4.0
DEADLINE_S = 8.0
READ_CAP_BYTES = 8192
USER_AGENT = "enceladus-web-verify/1"
HTTPS_URL_CLASS = "https_url"

# A source folder on GitHub is not a deployed site: a 200 from it would pass as proof of a deploy. These hosts are never
# a registered host, whatever a component's address says.
SOURCE_HOST_SUFFIXES = ("github.com", "githubusercontent.com", "githubassets.com")

NO_HOST_RULE = (
    "web.verify only reaches a host registered on one of the task's own components: a component whose "
    "component_address_class is https_url and whose component_address is the deployed site's https URL. "
    "If this task deploys through GitHub Actions, use the github_pr_deploy arc: the job object from github.run.jobs "
    "is its deploy evidence, and web.verify is not needed."
)


def is_source_host(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    return any(host == suffix or host.endswith("." + suffix) for suffix in SOURCE_HOST_SUFFIXES)


class WebVerifyError(Exception):
    """A refusal or failure with a stable code and the HTTP status to return."""

    def __init__(self, status: int, code: str, message: str, **details: Any):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details


def _fail(status: int, code: str, message: str, **details: Any) -> WebVerifyError:
    return WebVerifyError(status, code, message, **details)


@dataclass
class Deps:
    """Everything the verb touches outside itself. The Lambda builds one; tests build fakes."""

    get_task: Callable[[str, str], Tuple[int, Dict[str, Any]]]
    strict_claim: Callable[[str, Any], None]  # raises WebVerifyError(403, ...) unless the claim is valid
    load_components: Callable[[Sequence[str]], List[Dict[str, Any]]]  # component records by id; missing ones omitted
    resolve: Callable[[str], List[str]]  # host -> every address it resolves to (IPv4 and IPv6, as text)
    fetch: Callable[[str, str, str, float], int]  # (host, address, path_and_query, deadline_s) -> HTTP status
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)


# ---------------------------------------------------------------------------- the address rules


def is_global_address(text: str) -> bool:
    """True only for a publicly routable address. Every other kind is refused, IPv4-mapped IPv6 included."""
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return is_global_address(str(addr.ipv4_mapped))
        if addr.sixtofour is not None and not is_global_address(str(addr.sixtofour)):
            return False
        if addr.teredo is not None:
            return False
    return bool(
        addr.is_global
        and not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
                 or addr.is_reserved or addr.is_unspecified)
    )


# ---------------------------------------------------------------------------- the url rules


@dataclass(frozen=True)
class Target:
    host: str
    path_and_query: str
    url: str  # normalised: https://host + path_and_query, no fragment


def parse_url(raw: Any) -> Target:
    """The URL rules. Raises WebVerifyError(400) on the first one broken."""
    if not isinstance(raw, str) or not raw.strip():
        raise _fail(400, "URL_REQUIRED", "url is required: the https URL of the deployed site to check")
    text = raw.strip()
    if len(text) > MAX_URL_CHARS:
        raise _fail(400, "URL_INVALID", f"url is longer than {MAX_URL_CHARS} characters")
    if any(ord(c) < 0x21 or ord(c) > 0x7E for c in text):
        raise _fail(400, "URL_INVALID", "url must be plain ASCII with no spaces or control characters (percent-encode the rest)")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise _fail(400, "URL_INVALID", "url could not be parsed") from None
    if parts.scheme.lower() != "https":
        raise _fail(400, "URL_NOT_HTTPS", "web.verify takes https URLs only")
    if parts.username is not None or parts.password is not None or "@" in (parts.netloc or ""):
        raise _fail(400, "URL_HAS_USERINFO", "url must not carry a user name or password")
    if port not in (None, 443):
        raise _fail(400, "URL_PORT_NOT_ALLOWED", "only port 443 is allowed")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise _fail(400, "URL_INVALID", "url has no host")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise _fail(400, "URL_HOST_IS_AN_ADDRESS", "url must name a registered host, not an IP address")
    path = parts.path or "/"
    path_and_query = path + (f"?{parts.query}" if parts.query else "")
    return Target(host=host, path_and_query=path_and_query, url=f"https://{host}{path_and_query}")


def registered_hosts(components: Sequence[Mapping[str, Any]], source_links: Optional[List[str]] = None) -> List[str]:
    """Hosts of the https_url components. A component with a different class or a malformed address gives none, and
    so does a GitHub host: that address is a source link, not a site (it is listed in ``source_links`` when given)."""
    hosts: List[str] = []
    for comp in components:
        if str(comp.get("component_address_class") or "").strip().lower() != HTTPS_URL_CLASS:
            continue
        try:
            parts = urlsplit(str(comp.get("component_address") or "").strip())
            port = parts.port
        except ValueError:
            continue
        if parts.scheme.lower() != "https" or parts.username is not None or parts.password is not None or port not in (None, 443):
            continue
        host = (parts.hostname or "").lower().rstrip(".")
        if host and is_source_host(host):
            if source_links is not None and host not in source_links:
                source_links.append(host)
            continue
        if host and host not in hosts:
            hosts.append(host)
    return hosts


# ---------------------------------------------------------------------------- the real transport


def system_resolve(host: str) -> List[str]:
    """Every address the system resolver gives for host on 443, as text, de-duplicated, in answer order."""
    seen: List[str] = []
    for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM):
        ip = info[4][0]
        if ip not in seen:
            seen.append(ip)
    return seen


def pinned_get(host: str, address: str, path_and_query: str, deadline_s: float) -> int:
    """One GET to ``address`` (already checked) with the certificate verified for ``host``. Returns the status code.

    The request carries Host, a fixed User-Agent, Accept and Connection: close, nothing else. Only the status line and
    headers are read, at most READ_CAP_BYTES, and the connection is closed. No redirect is followed."""
    deadline = time.monotonic() + max(0.5, float(deadline_s))
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(min(CONNECT_TIMEOUT_S, max(0.5, deadline - time.monotonic())))
        sock.connect((address, 443))
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        tls = context.wrap_socket(sock, server_hostname=host)
        try:
            request = (
                f"GET {path_and_query} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n"
                "Accept: */*\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            tls.settimeout(min(READ_TIMEOUT_S, max(0.5, deadline - time.monotonic())))
            tls.sendall(request)
            data = b""
            while b"\r\n" not in data and len(data) < READ_CAP_BYTES:
                if time.monotonic() > deadline:
                    raise socket.timeout("deadline")
                chunk = tls.recv(min(1024, READ_CAP_BYTES - len(data)))
                if not chunk:
                    break
                data += chunk
        finally:
            try:
                tls.close()
            except OSError:
                pass
    finally:
        try:
            sock.close()
        except OSError:
            pass
    line = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    m = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s|$)", line)
    if not m:
        raise ValueError("not an HTTP status line")
    return int(m.group(1))


# ---------------------------------------------------------------------------- the verb


def _caller_checks(deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[str, Dict[str, Any]]:
    provider = str(body.get("provider") or "").strip()
    if not SESSION_RE.match(provider):
        raise _fail(
            403, "CALLER_NOT_A_SESSION",
            "web.verify is for server-minted sessions: provider must be an ENC-SES id (register and claim a session first)",
        )
    try:
        deps.strict_claim(provider, body.get("sci"))
    except WebVerifyError:
        raise
    except Exception as exc:  # noqa: BLE001 - a read that fails is a typed refusal, never an escaped exception
        raise _fail(
            503, "CLAIM_CHECK_UNAVAILABLE",
            "the session claim could not be checked; nothing was done", error_type=type(exc).__name__,
        )
    try:
        status, task = deps.get_task(project_id, task_id)
    except Exception as exc:  # noqa: BLE001
        raise _fail(
            503, "TRACKER_UNAVAILABLE", "the task could not be read; nothing was done", error_type=type(exc).__name__,
        )
    if status == 404:
        raise _fail(404, "NOT_FOUND", f"task {task_id} was not found in project {project_id}")
    if status != 200 or not isinstance(task, dict):
        raise _fail(502, "UPSTREAM_TRACKER", f"the tracker answered {status} for task {task_id}")
    if not (task.get("active_agent_session") and str(task.get("active_agent_session_id") or "") == provider):
        raise _fail(
            403, "CHECKOUT_REQUIRED",
            f"session {provider} does not hold the active checkout on {task_id}; web.verify acts only for the checkout holder",
            checkout_holder=str(task.get("active_agent_session_id") or ""),
        )
    return provider, task


def verify(deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """Run web.verify. Returns (200, {success, verb, url, http_status, checked_at}); every refusal raises WebVerifyError."""
    _, task = _caller_checks(deps, project_id, task_id, body)
    target = parse_url(body.get("url"))

    component_ids = [str(c).strip() for c in (task.get("components") or []) if str(c or "").strip()]
    if not component_ids:
        raise _fail(
            409, "NO_REGISTERED_HOST",
            f"task {task_id} has no components, so there is no registered host to check. " + NO_HOST_RULE,
        )
    try:
        components = deps.load_components(component_ids)
    except Exception as exc:  # noqa: BLE001
        raise _fail(
            503, "REGISTRY_UNAVAILABLE", "the component registry could not be read; nothing was done",
            error_type=type(exc).__name__,
        )
    source_links: List[str] = []
    hosts = registered_hosts(components, source_links)
    if not hosts:
        if source_links:
            raise _fail(
                409, "NO_REGISTERED_HOST",
                f"the only https_url address(es) on task {task_id}'s components ({', '.join(source_links)}) are source "
                "links on GitHub, not a deployed site, so there is nothing to verify. " + NO_HOST_RULE,
                components=component_ids, source_link_hosts=source_links,
            )
        raise _fail(
            409, "NO_REGISTERED_HOST",
            f"none of task {task_id}'s components ({', '.join(component_ids)}) has a component_address of class https_url. "
            + NO_HOST_RULE,
            components=component_ids,
        )
    if target.host not in hosts:
        raise _fail(
            403, "HOST_NOT_REGISTERED",
            f"{target.host} is not registered on any of task {task_id}'s components; the registered hosts are: "
            + ", ".join(hosts),
            registered_hosts=hosts,
        )

    try:
        addresses = deps.resolve(target.host)
    except Exception as exc:  # noqa: BLE001
        raise _fail(
            502, "HOST_UNRESOLVED", f"{target.host} could not be resolved", error_type=type(exc).__name__,
        )
    if not addresses:
        raise _fail(502, "HOST_UNRESOLVED", f"{target.host} did not resolve to any address")
    bad = [a for a in addresses if not is_global_address(a)]
    if bad:
        raise _fail(
            403, "ADDRESS_NOT_ALLOWED",
            f"{target.host} resolves to an address that is not publicly routable (private, loopback, link-local, "
            "carrier-grade NAT, multicast or reserved); web.verify does not connect to it",
            blocked_addresses=bad,
        )

    last: Optional[Exception] = None
    status_code: Optional[int] = None
    deadline = time.monotonic() + DEADLINE_S
    for address in addresses:
        remaining = deadline - time.monotonic()
        if remaining <= 0.5:
            break
        try:
            status_code = deps.fetch(target.host, address, target.path_and_query, remaining)
            break
        except Exception as exc:  # noqa: BLE001 - try the next checked address
            last = exc
    if status_code is None:
        raise _fail(
            502, "FETCH_FAILED",
            f"{target.host} did not answer a GET over https with a valid certificate in time",
            error_type=type(last).__name__ if last else "Timeout",
        )

    checked_at = deps.now().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return 200, {"success": True, "verb": VERB, "url": target.url, "http_status": status_code, "checked_at": checked_at}


def run(deps: Deps, project_id: str, task_id: str, body: Mapping[str, Any]) -> Tuple[int, Dict[str, Any]]:
    """verify(), with every refusal turned into (status, {success: False, code, message, ...})."""
    try:
        return verify(deps, project_id, task_id, body or {})
    except WebVerifyError as exc:
        out: Dict[str, Any] = {"success": False, "verb": VERB, "code": exc.code, "message": exc.message}
        out.update({k: v for k, v in exc.details.items() if v is not None})
        return exc.status, out
    except Exception as exc:  # noqa: BLE001 - nothing escapes as a bare 500
        logger.exception("[ERROR] web.verify stopped on an unexpected %s", type(exc).__name__)
        return 500, {
            "success": False, "verb": VERB, "code": "WEB_VERIFY_INTERNAL",
            "message": "web.verify stopped on an unexpected error; nothing was changed", "error_type": type(exc).__name__,
        }
