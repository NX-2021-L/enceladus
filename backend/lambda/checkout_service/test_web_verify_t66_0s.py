"""ENC-TSK-T66-0S (lane D, G2): web.verify, the web_deploy_evidence an MCP-only agent can get.

No network, no DNS, no AWS: every outside touch is a fake. What these tests hold:

* the URL rules (https, port 443, no userinfo, ASCII, no address literal) and the registered-host rule (exact host of
  an https_url component of the task's own components; a task without one is told so);
* every non-global address is refused after resolution, a mixed answer is refused whole, and the connection is made to
  an address that was checked, never to a second lookup;
* the caller checks: an ENC-SES id, a valid SCI, the active checkout;
* the answer is url, http_status and checked_at and nothing else, and a redirect is not followed;
* the request that goes out carries four headers and none of the caller's.

Run: python3 -m pytest test_web_verify_t66_0s.py -q
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "shared_layer", "python"))

import web_verify as wv  # noqa: E402

_SPEC = importlib.util.spec_from_file_location(
    "checkout_service_t66_0s", os.path.join(os.path.dirname(__file__), "lambda_function.py")
)
checkout_service = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
sys.modules[_SPEC.name] = checkout_service
_SPEC.loader.exec_module(checkout_service)

SES = "ENC-SES-0S1"
SCI = "SCI-" + "0" * 32
NOW = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
SITE = {"component_id": "comp-site", "component_address": "https://app.example.net/", "component_address_class": "https_url"}
LAMBDA = {"component_id": "comp-fn", "component_address": "arn:aws:lambda:us-west-2:111122223333:function:x", "component_address_class": "aws_arn"}


def task(**extra):
    base = {"active_agent_session": True, "active_agent_session_id": SES, "components": ["comp-site", "comp-fn"]}
    base.update(extra)
    return base


class Fakes:
    def __init__(self, *, task_=None, components=None, addresses=None, status=200, claim_error=None, get_status=200,
                 resolve_error=None, fetch_errors=()):
        self.task = task_ if task_ is not None else task()
        self.components = [SITE, LAMBDA] if components is None else components
        self.addresses = ["93.184.216.34"] if addresses is None else addresses
        self.status = status
        self.claim_error = claim_error
        self.get_status = get_status
        self.resolve_error = resolve_error
        self.fetch_errors = list(fetch_errors)
        self.fetched = []
        self.resolved = []
        self.loaded = []

    def deps(self):
        def strict_claim(session, sci):
            if self.claim_error:
                raise self.claim_error
        def get_task(project, task_id):
            return self.get_status, self.task
        def load_components(ids):
            self.loaded.append(list(ids))
            return [c for c in self.components if c["component_id"] in ids]
        def resolve(host):
            self.resolved.append(host)
            if self.resolve_error:
                raise self.resolve_error
            return list(self.addresses)
        def fetch(host, address, path, deadline):
            self.fetched.append((host, address, path))
            if self.fetch_errors:
                raise self.fetch_errors.pop(0)
            return self.status
        return wv.Deps(get_task=get_task, strict_claim=strict_claim, load_components=load_components,
                       resolve=resolve, fetch=fetch, now=lambda: NOW)


def body(**over):
    base = {"provider": SES, "sci": SCI, "url": "https://app.example.net/index.html"}
    base.update(over)
    return base


def run(fakes, **over):
    return wv.run(fakes.deps(), "enceladus", "ENC-TSK-1", body(**over))


class UrlRuleTests(unittest.TestCase):
    def test_a_good_url_is_normalised(self):
        t = wv.parse_url("HTTPS://App.Example.NET:443/a/b?x=1#frag")
        self.assertEqual((t.host, t.path_and_query, t.url), ("app.example.net", "/a/b?x=1", "https://app.example.net/a/b?x=1"))
        self.assertEqual(wv.parse_url("https://app.example.net").path_and_query, "/")

    def test_every_rule_refuses(self):
        cases = {
            "URL_REQUIRED": [None, "", "   ", 5],
            "URL_NOT_HTTPS": ["http://app.example.net/", "ftp://app.example.net/", "//app.example.net/", "app.example.net"],
            "URL_HAS_USERINFO": ["https://user@app.example.net/", "https://user:pw@app.example.net/", "https://a.example.net@app.example.net/"],
            "URL_PORT_NOT_ALLOWED": ["https://app.example.net:8443/", "https://app.example.net:80/"],
            "URL_HOST_IS_AN_ADDRESS": ["https://93.184.216.34/", "https://127.0.0.1/", "https://[::1]/", "https://[2606:2800:220:1::1]/"],
            "URL_INVALID": ["https://app.example.net/a b", "https://app.example.net/\r\nX: y", "https://app.example.net/\u00e9",
                            "https://" + "a" * 2000 + ".net/", "https:///path", "https://app.example.net:notaport/"],
        }
        for code, urls in cases.items():
            for u in urls:
                with self.assertRaises(wv.WebVerifyError, msg=repr(u)) as ctx:
                    wv.parse_url(u)
                self.assertEqual(ctx.exception.status, 400)
                self.assertEqual(ctx.exception.code, code, repr(u))


class RegisteredHostTests(unittest.TestCase):
    def test_only_https_url_components_count(self):
        self.assertEqual(wv.registered_hosts([SITE, LAMBDA]), ["app.example.net"])
        self.assertEqual(wv.registered_hosts([LAMBDA]), [])

    def test_github_hosts_are_source_links_not_sites(self):
        for addr in ("https://github.com/NX-2021-L/enceladus/tree/main/x", "https://api.github.com/repos/x", "https://raw.githubusercontent.com/x/y/z",
                     "https://GitHub.com./x", "https://objects.githubusercontent.com/x", "https://github.githubassets.com/x"):
            links = []
            comp = {"component_address": addr, "component_address_class": "https_url"}
            self.assertEqual(wv.registered_hosts([comp], links), [], addr)
            self.assertEqual(len(links), 1, addr)
        # a look-alike is an ordinary host
        self.assertEqual(wv.registered_hosts([{"component_address": "https://notgithub.com/", "component_address_class": "https_url"}]), ["notgithub.com"])
        self.assertEqual(wv.registered_hosts([{"component_address": "https://github.com.evil.net/", "component_address_class": "https_url"}]), ["github.com.evil.net"])

    def test_a_malformed_or_unsafe_address_gives_no_host(self):
        for addr in ("http://app.example.net/", "https://u:p@app.example.net/", "https://app.example.net:8443/", "not a url", "", "https://[bad"):
            comp = {"component_address": addr, "component_address_class": "https_url"}
            self.assertEqual(wv.registered_hosts([comp]), [], addr)

    def test_hosts_are_lowercased_deduplicated_and_trailing_dot_dropped(self):
        a = {"component_address": "https://App.Example.net./x", "component_address_class": "HTTPS_URL"}
        b = {"component_address": "https://app.example.net/y", "component_address_class": "https_url"}
        self.assertEqual(wv.registered_hosts([a, b]), ["app.example.net"])


class AddressRuleTests(unittest.TestCase):
    def test_refused_addresses(self):
        for a in ("10.0.0.1", "172.16.5.4", "192.168.1.1", "127.0.0.1", "169.254.169.254", "0.0.0.0", "100.64.0.1",
                  "224.0.0.1", "240.0.0.1", "198.18.0.1", "192.0.2.1", "::1", "::", "fe80::1", "fc00::1", "fd00::1",
                  "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "2002:7f00:1::1",
                  "2001:0:4136:e378:8000:63bf:3fff:fdd2", "not an address", ""):
            self.assertFalse(wv.is_global_address(a), a)

    def test_allowed_addresses(self):
        for a in ("93.184.216.34", "8.8.8.8", "1.1.1.1", "2606:2800:220:1:248:1893:25c8:1946", "::ffff:8.8.8.8"):
            self.assertTrue(wv.is_global_address(a), a)


class VerifyTests(unittest.TestCase):
    def test_success_returns_exactly_the_three_values(self):
        f = Fakes()
        status, out = run(f)
        self.assertEqual(status, 200)
        self.assertEqual(out, {"success": True, "verb": "web_verify", "url": "https://app.example.net/index.html",
                               "http_status": 200, "checked_at": "2026-12-23T12:00:00Z"})
        self.assertEqual(f.fetched, [("app.example.net", "93.184.216.34", "/index.html")])

    def test_a_non_200_is_returned_as_it_is_for_the_gate_to_judge(self):
        for code in (301, 302, 404, 503):
            status, out = run(Fakes(status=code))
            self.assertEqual((status, out["http_status"]), (200, code))

    def test_the_task_components_are_the_only_ones_read(self):
        f = Fakes()
        run(f)
        self.assertEqual(f.loaded, [["comp-site", "comp-fn"]])

    def test_caller_must_be_a_session(self):
        for provider in ("claude_agent_sdk", "", None, "ENC-SES-", "user@example.com", "enc-ses-abc"):
            f = Fakes()
            status, out = run(f, provider=provider)
            self.assertEqual((status, out["code"]), (403, "CALLER_NOT_A_SESSION"), provider)
            self.assertEqual((f.fetched, f.resolved, f.loaded), ([], [], []))

    def test_a_bad_claim_is_refused_before_the_task_is_read(self):
        err = wv.WebVerifyError(403, "SCI_REQUIRED", "a valid Session Claim ID is required", sci_failure_mode="revoked_sci")
        f = Fakes(claim_error=err)
        status, out = run(f)
        self.assertEqual((status, out["code"], out["sci_failure_mode"]), (403, "SCI_REQUIRED", "revoked_sci"))
        self.assertEqual((f.fetched, f.resolved, f.loaded), ([], [], []))

    def test_a_claim_check_that_breaks_is_a_typed_refusal(self):
        status, out = run(Fakes(claim_error=RuntimeError("boom")))
        self.assertEqual((status, out["code"]), (503, "CLAIM_CHECK_UNAVAILABLE"))

    def test_the_caller_must_hold_the_checkout(self):
        for t in (task(active_agent_session_id="ENC-SES-OTHER"), task(active_agent_session=False), task(active_agent_session_id="")):
            f = Fakes(task_=t)
            status, out = run(f)
            self.assertEqual((status, out["code"]), (403, "CHECKOUT_REQUIRED"))
            self.assertEqual(f.fetched, [])

    def test_task_read_failures(self):
        self.assertEqual(run(Fakes(get_status=404))[0], 404)
        self.assertEqual(run(Fakes(get_status=500))[1]["code"], "UPSTREAM_TRACKER")

    def test_a_task_without_components_is_told_so(self):
        status, out = run(Fakes(task_=task(components=[])))
        self.assertEqual((status, out["code"]), (409, "NO_REGISTERED_HOST"))
        self.assertIn("component_address_class is https_url", out["message"])

    def test_components_without_a_usable_host_say_so(self):
        f = Fakes(components=[LAMBDA])
        status, out = run(f)
        self.assertEqual((status, out["code"]), (409, "NO_REGISTERED_HOST"))
        self.assertIn("https_url", out["message"])
        self.assertEqual(f.resolved, [])

    def test_a_task_whose_only_https_url_is_a_github_source_link_is_told_so(self):
        src = {"component_id": "comp-src", "component_address": "https://github.com/NX-2021-L/enceladus/tree/main/x", "component_address_class": "https_url"}
        for url in ("https://app.example.net/", "https://github.com/NX-2021-L/enceladus"):
            f = Fakes(components=[src], task_=task(components=["comp-src"]))
            status, out = run(f, url=url)
            self.assertEqual((status, out["code"]), (409, "NO_REGISTERED_HOST"), url)
            self.assertIn("source links on GitHub, not a deployed site", out["message"])
            self.assertIn("github_pr_deploy", out["message"])
            self.assertIn("github.run.jobs", out["message"])
            self.assertEqual(out["source_link_hosts"], ["github.com"])
            self.assertEqual((f.resolved, f.fetched), ([], []))

    def test_the_refusal_points_a_github_actions_task_at_its_own_arc(self):
        status, out = run(Fakes(components=[LAMBDA]))
        self.assertIn("github_pr_deploy", out["message"])
        self.assertNotIn("Register the site", out["message"])

    def test_a_host_not_on_the_task_is_refused_and_the_registered_hosts_are_named(self):
        for url in ("https://evil.example.org/", "https://sub.app.example.net/", "https://example.net/", "https://app.example.net.evil.org/"):
            f = Fakes()
            status, out = run(f, url=url)
            self.assertEqual((status, out["code"]), (403, "HOST_NOT_REGISTERED"), url)
            self.assertEqual(out["registered_hosts"], ["app.example.net"])
            self.assertEqual((f.resolved, f.fetched), ([], []), "no lookup and no request for a host that is not registered")

    def test_a_registry_that_cannot_be_read_is_a_typed_refusal(self):
        f = Fakes()
        deps = f.deps()
        deps.load_components = lambda ids: (_ for _ in ()).throw(RuntimeError("denied"))
        status, out = wv.run(deps, "enceladus", "ENC-TSK-1", body())
        self.assertEqual((status, out["code"]), (503, "REGISTRY_UNAVAILABLE"))

    def test_every_non_global_address_is_refused_after_resolution(self):
        for addr in ("10.0.0.5", "127.0.0.1", "169.254.169.254", "192.168.0.10", "100.64.1.1", "::1", "fe80::1", "::ffff:10.0.0.1"):
            f = Fakes(addresses=[addr])
            status, out = run(f)
            self.assertEqual((status, out["code"]), (403, "ADDRESS_NOT_ALLOWED"), addr)
            self.assertEqual(out["blocked_addresses"], [addr])
            self.assertEqual(f.fetched, [])

    def test_a_mixed_answer_is_refused_whole(self):
        f = Fakes(addresses=["93.184.216.34", "10.0.0.5"])
        status, out = run(f)
        self.assertEqual((status, out["code"]), (403, "ADDRESS_NOT_ALLOWED"))
        self.assertEqual(f.fetched, [])

    def test_the_connection_goes_to_a_checked_address_and_resolution_is_done_once(self):
        f = Fakes(addresses=["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"])
        run(f)
        self.assertEqual(f.resolved, ["app.example.net"])
        self.assertIn(f.fetched[0][1], f.addresses)

    def test_the_next_checked_address_is_tried_when_one_fails(self):
        f = Fakes(addresses=["93.184.216.34", "8.8.8.8"], fetch_errors=[TimeoutError("slow")])
        status, out = run(f)
        self.assertEqual((status, out["http_status"]), (200, 200))
        self.assertEqual([x[1] for x in f.fetched], ["93.184.216.34", "8.8.8.8"])

    def test_no_answer_is_a_typed_refusal_that_names_no_response_text(self):
        f = Fakes(fetch_errors=[OSError("x")])
        status, out = run(f)
        self.assertEqual((status, out["code"]), (502, "FETCH_FAILED"))
        self.assertNotIn("http_status", out)

    def test_resolution_failures(self):
        self.assertEqual(run(Fakes(resolve_error=OSError("nxdomain")))[1]["code"], "HOST_UNRESOLVED")
        self.assertEqual(run(Fakes(addresses=[]))[1]["code"], "HOST_UNRESOLVED")

    def test_url_rules_apply_before_any_registry_read(self):
        f = Fakes()
        status, out = run(f, url="http://app.example.net/")
        self.assertEqual((status, out["code"]), (400, "URL_NOT_HTTPS"))
        self.assertEqual(f.loaded, [])

    def test_an_unexpected_error_is_a_typed_500_with_no_text(self):
        f = Fakes()
        deps = f.deps()
        # a failed fetch is caught per address (FETCH_FAILED); break something outside that net
        deps.now = lambda: (_ for _ in ()).throw(RuntimeError("secret-looking text"))
        status, out = wv.run(deps, "enceladus", "ENC-TSK-1", body())
        self.assertEqual((status, out["code"]), (500, "WEB_VERIFY_INTERNAL"))
        self.assertNotIn("secret", json.dumps(out))


class _FakeSock:
    sent = b""
    peer = None
    closed = False

    def __init__(self, family, kind):
        self.family = family
        _FakeSock.instance = self

    def settimeout(self, t):
        pass

    def connect(self, addr):
        _FakeSock.peer = addr

    def close(self):
        _FakeSock.closed = True


class _FakeTls:
    def __init__(self, reply):
        self.reply = reply
        self.sent = b""
        self.closed = False
        self.reads = 0

    def settimeout(self, t):
        pass

    def sendall(self, data):
        self.sent += data

    def recv(self, n):
        self.reads += 1
        out, self.reply = self.reply[:n], self.reply[n:]
        return out

    def close(self):
        self.closed = True


class PinnedGetTests(unittest.TestCase):
    def _go(self, reply, host="app.example.net", address="93.184.216.34", path="/x?y=1"):
        tls = _FakeTls(reply)
        seen = {}

        class Ctx:
            minimum_version = None
            def wrap_socket(self, sock, server_hostname=None):
                seen["server_hostname"] = server_hostname
                return tls

        with patch.object(wv.socket, "socket", _FakeSock), patch.object(wv.ssl, "create_default_context", lambda: Ctx()):
            status = wv.pinned_get(host, address, path, 5.0)
        return status, tls, seen

    def test_status_is_read_from_the_status_line_and_nothing_else(self):
        status, tls, seen = self._go(b"HTTP/1.1 200 OK\r\nSet-Cookie: s=1\r\nContent-Length: 5\r\n\r\nhello")
        self.assertEqual(status, 200)
        self.assertEqual(seen["server_hostname"], "app.example.net")
        self.assertEqual(_FakeSock.peer, ("93.184.216.34", 443))
        self.assertTrue(tls.closed)

    def test_the_request_carries_four_headers_and_none_of_the_callers(self):
        _, tls, _ = self._go(b"HTTP/1.1 204 No Content\r\n\r\n")
        lines = tls.sent.decode("ascii").split("\r\n")
        self.assertEqual(lines[0], "GET /x?y=1 HTTP/1.1")
        names = sorted(l.split(":", 1)[0] for l in lines[1:] if l)
        self.assertEqual(names, ["Accept", "Connection", "Host", "User-Agent"])

    def test_a_redirect_is_returned_not_followed(self):
        status, tls, _ = self._go(b"HTTP/1.1 301 Moved\r\nLocation: https://elsewhere.example.org/\r\n\r\n")
        self.assertEqual(status, 301)
        self.assertEqual(tls.sent.count(b"GET "), 1)

    def test_a_non_http_answer_is_an_error(self):
        for reply in (b"garbage\r\n\r\n", b"", b"HTTP/1.1 abc\r\n\r\n"):
            with self.assertRaises(ValueError):
                self._go(reply)

    def test_a_status_line_that_never_ends_is_read_only_up_to_the_cap(self):
        tls = _FakeTls(b"HTTP/1.1 200 " + b"A" * 100000)
        class Ctx:
            minimum_version = None
            def wrap_socket(self, sock, server_hostname=None):
                return tls
        with patch.object(wv.socket, "socket", _FakeSock), patch.object(wv.ssl, "create_default_context", lambda: Ctx()):
            self.assertEqual(wv.pinned_get("app.example.net", "93.184.216.34", "/", 5.0), 200)
        self.assertLessEqual(len(b"HTTP/1.1 200 " + b"A" * 100000) - len(tls.reply), wv.READ_CAP_BYTES)

    def test_ipv6_uses_an_ipv6_socket(self):
        self._go(b"HTTP/1.1 200 OK\r\n\r\n", address="2606:2800:220:1:248:1893:25c8:1946")
        self.assertEqual(_FakeSock.instance.family, wv.socket.AF_INET6)


class RouteDeclarationTests(unittest.TestCase):
    def test_the_route_is_declared_in_both_api_templates(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
        for name in ("03-api.yaml", "03-api-import-escalation-authorizer-p01.yaml"):
            text = open(os.path.join(root, "infrastructure", "cloudformation", name), encoding="utf-8").read()
            for method in ("POST", "OPTIONS"):
                self.assertIn(f"RouteKey: {method} /api/v1/checkout/{{project}}/task/{{taskId}}/web_verify\n", text, (name, method))

    def test_no_new_iam_statement_or_environment_variable_is_needed(self):
        # the verb reads the component registry the function already reads (COMPONENTS_TABLE) and makes an outbound GET
        self.assertEqual(checkout_service.COMPONENTS_TABLE, os.environ.get("COMPONENTS_TABLE", "component-registry"))


class HandlerTests(unittest.TestCase):
    def test_the_route_renders_success_and_refusal(self):
        f = Fakes()
        with patch.object(checkout_service, "_web_verify_deps", f.deps):
            ok = checkout_service._handle_web_verify("enceladus", "ENC-TSK-1", body())
            self.assertEqual(ok["statusCode"], 200)
            self.assertEqual(sorted(json.loads(ok["body"])), ["checked_at", "http_status", "success", "url", "verb"])
            no = checkout_service._handle_web_verify("enceladus", "ENC-TSK-1", body(url="https://evil.example.org/"))
            self.assertEqual(no["statusCode"], 403)
            self.assertIn("HOST_NOT_REGISTERED", no["body"])

    def test_the_route_is_dispatched_by_action_name_and_method(self):
        parsed = checkout_service._parse_path("/api/v1/checkout/enceladus/task/ENC-TSK-1/web_verify")
        self.assertEqual((parsed["route"], parsed["action"]), ("task_action", "web_verify"))
        self.assertEqual(checkout_service._wa_tool_for("POST", "/api/v1/checkout/enceladus/task/ENC-TSK-1/web_verify")[0], "checkout.web_verify")

    def test_a_desk_claim_refusal_becomes_a_web_verify_refusal(self):
        err = checkout_service._desk_writes.DeskWriteError(403, "SCI_REQUIRED", "nope", sci_failure_mode="expired_sci")
        with patch.object(checkout_service, "_desk_strict_claim", side_effect=err):
            with self.assertRaises(wv.WebVerifyError) as ctx:
                checkout_service._web_verify_strict_claim(SES, SCI)
        self.assertEqual((ctx.exception.status, ctx.exception.code), (403, "SCI_REQUIRED"))
        self.assertEqual(ctx.exception.details["sci_failure_mode"], "expired_sci")


if __name__ == "__main__":
    unittest.main()


class EveryCodeKeepsItsNameTests(unittest.TestCase):
    """ENC-TSK-T66-0U: every code web_verify.py can raise is what the route answers with (never a generic one)."""

    def test_every_code_in_the_module_reaches_the_answer_unchanged(self):
        import re
        src = open(os.path.join(os.path.dirname(__file__), "web_verify.py"), encoding="utf-8").read()
        codes = sorted(set(re.findall(r'_fail\(\s*\d+,\s*"([A-Z][A-Z0-9_]{3,})"', src)))
        self.assertGreaterEqual(len(codes), 18)
        for code in codes:
            def claim(session, sci, _code=code):
                raise wv.WebVerifyError(409, _code, f"says {_code}")
            f = Fakes()
            deps = f.deps()
            deps.strict_claim = claim
            with patch.object(checkout_service, "_web_verify_deps", lambda d=deps: d):
                resp = checkout_service._handle_web_verify("enceladus", "ENC-TSK-1", body())
            self.assertEqual(resp["statusCode"], 409, code)
            envelope = json.loads(resp["body"])["error_envelope"]
            self.assertEqual(envelope["code"], code)
            self.assertNotIn("INTERNAL", json.dumps(envelope))


KEY = "k-" + "Z9" * 12  # a planted internal key; it must never appear in an answer, an exception or a log line


class _Resp:
    def __init__(self, payload):
        import io
        self._b = io.BytesIO(json.dumps(payload).encode())

    def read(self):
        return self._b.read()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class RegistryReadTests(unittest.TestCase):
    """ENC-TSK-T66-0U: web.verify reads each component through the coordination API, the way the desk reads the lease."""

    BASE = "https://enceladus-gamma.jreese.net/api/v1/coordination"

    def run_read(self, answers, ids=("comp-site", "comp-fn"), base=BASE, key=KEY):
        import urllib.error
        seen = []

        def fake_urlopen(req, timeout=None):
            seen.append((req.full_url, dict(req.header_items()), timeout))
            answer = answers[len(seen) - 1] if isinstance(answers, list) else answers
            if isinstance(answer, Exception):
                raise answer
            return _Resp(answer)

        with patch.object(checkout_service, "DELIVERY_LEASE_API_BASE", base), \
             patch.object(checkout_service, "_PRIMARY_INTERNAL_KEY", key), \
             patch.object(checkout_service.urllib.request, "urlopen", fake_urlopen):
            try:
                return checkout_service._web_verify_components(list(ids)), seen, None
            except Exception as exc:  # noqa: BLE001
                return None, seen, exc

    def http(self, code):
        import urllib.error
        return urllib.error.HTTPError("https://x/y", code, "msg", {}, None)

    def test_each_component_is_read_with_the_internal_key_from_the_delivery_lease_base(self):
        ok = {"success": True, "component": {"component_id": "x", "component_address": "https://app.example.net/", "component_address_class": "https_url",
                                              "description": "must not be kept", "required_transition_type": "code"}}
        rows, seen, err = self.run_read(ok)
        self.assertIsNone(err)
        self.assertEqual([u for u, _, _ in seen], [f"{self.BASE}/components/comp-site", f"{self.BASE}/components/comp-fn"])
        for _, headers, timeout in seen:
            self.assertEqual(headers.get("X-coordination-internal-key"), KEY)
            self.assertLessEqual(timeout, 5.0)
        # only the two address fields (and the id) are kept
        self.assertEqual(rows[0], {"component_id": "comp-site", "component_address": "https://app.example.net/", "component_address_class": "https_url"})

    def test_a_404_leaves_the_component_out(self):
        rows, _, err = self.run_read([self.http(404), {"component": {"component_address": "https://a.example.net/", "component_address_class": "https_url"}}])
        self.assertIsNone(err)
        self.assertEqual([r["component_id"] for r in rows], ["comp-fn"])

    def test_a_proposal_is_not_a_component(self):
        rows, _, err = self.run_read({"success": True, "proposal": {"component_address": "https://p.example.net/"}})
        self.assertIsNone(err)
        self.assertEqual(rows, [])

    def test_a_failed_read_is_registry_unavailable_and_names_no_key(self):
        import urllib.error
        for failure in (self.http(500), self.http(403), urllib.error.URLError("boom"), TimeoutError("slow"), OSError("down")):
            rows, _, err = self.run_read(failure)
            self.assertIsNone(rows)
            self.assertIsNotNone(err, failure)
            self.assertNotIn(KEY, str(err))
            self.assertNotIn(KEY, repr(err))

    def test_an_unset_base_or_key_is_registry_unavailable_with_no_request(self):
        for base, key in (("", KEY), ("   ", KEY), (None, KEY), (self.BASE, "")):
            rows, seen, err = self.run_read({"component": {}}, base=base, key=key)
            self.assertIsNone(rows)
            self.assertIsNotNone(err)
            self.assertEqual(seen, [])

    def test_a_non_json_answer_is_registry_unavailable(self):
        class Bad:
            def read(self):
                return b"<html>not json</html>"
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        with patch.object(checkout_service, "DELIVERY_LEASE_API_BASE", self.BASE), \
             patch.object(checkout_service, "_PRIMARY_INTERNAL_KEY", KEY), \
             patch.object(checkout_service.urllib.request, "urlopen", lambda req, timeout=None: Bad()):
            with self.assertRaises(RuntimeError) as ctx:
                checkout_service._web_verify_components(["comp-site"])
        self.assertNotIn(KEY, str(ctx.exception))

    def test_the_verb_answers_registry_unavailable_without_the_key_in_any_field(self):
        f = Fakes()
        deps = f.deps()
        deps.load_components = lambda ids: checkout_service._web_verify_components(ids)
        with patch.object(checkout_service, "DELIVERY_LEASE_API_BASE", self.BASE), \
             patch.object(checkout_service, "_PRIMARY_INTERNAL_KEY", KEY), \
             patch.object(checkout_service.urllib.request, "urlopen", lambda req, timeout=None: (_ for _ in ()).throw(self.http(502))):
            status, out = wv.run(deps, "enceladus", "ENC-TSK-1", body())
        self.assertEqual((status, out["code"]), (503, "REGISTRY_UNAVAILABLE"))
        self.assertNotIn(KEY, json.dumps(out))

    def test_a_task_whose_components_have_no_https_url_is_told_so_on_the_real_path(self):
        f = Fakes()
        deps = f.deps()
        deps.load_components = lambda ids: checkout_service._web_verify_components(ids)
        answer = {"component": {"component_address": "arn:aws:lambda:us-west-2:111122223333:function:x", "component_address_class": "aws_arn"}}
        with patch.object(checkout_service, "DELIVERY_LEASE_API_BASE", self.BASE), \
             patch.object(checkout_service, "_PRIMARY_INTERNAL_KEY", KEY), \
             patch.object(checkout_service.urllib.request, "urlopen", lambda req, timeout=None: _Resp(answer)):
            status, out = wv.run(deps, "enceladus", "ENC-TSK-1", body())
        self.assertEqual((status, out["code"]), (409, "NO_REGISTERED_HOST"))

    def test_the_infrastructure_templates_are_not_changed_for_this(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
        text = open(os.path.join(root, "infrastructure", "cloudformation", "02-compute.yaml"), encoding="utf-8").read()
        self.assertNotIn("ComponentRegistryGammaRead", text)
        self.assertNotIn("COMPONENTS_TABLE: !If", text)
