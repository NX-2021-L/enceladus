"""test_code_snapshot.py -- ENC-TSK-T64-0C: the snapshot fill route and the store.

No network, no AWS, no credential. The token is the string "fake-token"; every test that
looks at output checks it never appears in a response or a log record.

Run: python3 -m pytest test_code_snapshot.py -v
"""

from __future__ import annotations

import gzip
import io
import logging
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "shared_layer", "python"))

import code_snapshot as cs  # noqa: E402
from enceladus_shared import code_repos  # noqa: E402

SHA = "a" * 40
SHA2 = "b" * 40
TOKEN = "fake-token"


def _entry(repo, read_class="readable", **kw):
    e = {"repo": repo, "read_class": read_class, "write": True}
    e.update(kw)
    return e


def _registry(*pairs):
    """pairs of (project_id, entry) -> {lower repo: {project_id, entry}} via the real builder."""
    items = {}
    for pid, entry in pairs:
        items.setdefault(pid, []).append(entry)
    return code_repos.build_registry([{"project_id": pid, "code_repos": es} for pid, es in items.items()])


class FakeBody(io.BytesIO):
    pass


class FakeTransport:
    """Scripted GitHub: ref lookups return SHA, tarball returns a 302 then a gzip body."""

    def __init__(self, *, ref_status=200, ref_body=SHA.encode(), tar_bytes=None, tar_status=302, content_length=None):
        self.calls = []
        self.ref_status = ref_status
        self.ref_body = ref_body
        self.tar_bytes = tar_bytes if tar_bytes is not None else gzip.compress(b"x" * 2048)
        self.tar_status = tar_status
        self.content_length = content_length

    def request(self, url, headers, timeout):
        self.calls.append((url, dict(headers)))
        if "/commits/" in url:
            return self.ref_status, {}, FakeBody(self.ref_body)
        if "/tarball/" in url:
            if self.tar_status == 302:
                return 302, {"location": "https://codeload.github.com/o/r/legacy.tar.gz/" + SHA + "?token=signed"}, FakeBody(b"")
            return self.tar_status, {}, FakeBody(b"")
        if "codeload.github.com" in url:
            h = {}
            if self.content_length is not None:
                h["content-length"] = str(self.content_length)
            return 200, h, FakeBody(self.tar_bytes)
        raise AssertionError(f"unexpected url {url}")


class FakeS3:
    def __init__(self, existing=None):
        self.objects = dict(existing or {})
        self.uploads = []

    def head_object(self, Bucket, Key):
        if (Bucket, Key) in self.objects:
            return {"ContentLength": self.objects[(Bucket, Key)]}
        err = Exception("not found")
        err.response = {"Error": {"Code": "404"}}
        raise err

    def upload_file(self, path, bucket, key, ExtraArgs=None):
        with open(path, "rb") as fh:
            data = fh.read()
        self.uploads.append({"bucket": bucket, "key": key, "bytes": len(data), "extra": ExtraArgs, "magic": data[:2]})
        self.objects[(bucket, key)] = len(data)


def _deps(registry, *, transport=None, s3=None, config=None, mints=None):
    mints = mints if mints is not None else []

    def mint(bare):
        mints.append(bare)
        return TOKEN

    return cs.FillDeps(
        code_repos=code_repos,
        load_project_entries=lambda pid: [
            v["entry"] for v in registry.values() if v["project_id"] == pid
        ],
        load_registry=lambda: registry,
        mint=mint,
        transport=transport or FakeTransport(),
        s3=s3 or FakeS3(),
        config=config or cs.FillConfig(bucket="jreese-net", prefix=""),
    ), mints


ENC = _registry(("enceladus", _entry("NX-2021-L/enceladus", default_ref="v4/main")))


class RegistryGateTests(unittest.TestCase):
    def test_an_excluded_repo_is_never_fetched_and_no_token_is_minted(self):
        reg = _registry(("mom", _entry("NX-2021-L/nana", "excluded", tied_to_other_people=True)))
        deps, mints = _deps(reg)
        with self.assertRaises(cs.FillError) as cm:
            cs.fill(deps, repo="NX-2021-L/nana")
        self.assertEqual((cm.exception.status, cm.exception.code), (403, "REPO_EXCLUDED"))
        self.assertIn("excluded by io's rule", cm.exception.message)
        self.assertEqual(mints, [])
        self.assertEqual(deps.transport.calls, [])
        self.assertEqual(deps.s3.uploads, [])

    def test_an_unclassified_repo_is_never_fetched(self):
        deps, mints = _deps(ENC)
        with self.assertRaises(cs.FillError) as cm:
            cs.fill(deps, repo="NX-2021-L/not-listed")
        self.assertEqual((cm.exception.status, cm.exception.code), (404, "REPO_NOT_REGISTERED"))
        self.assertEqual((mints, deps.transport.calls), ([], []))

    def test_a_project_reads_only_repos_on_its_own_record(self):
        reg = _registry(
            ("enceladus", _entry("NX-2021-L/enceladus")),
            ("finance", _entry("NX-2021-L/finance")),
        )
        deps, mints = _deps(reg)
        with self.assertRaises(cs.FillError) as cm:
            cs.fill(deps, repo="NX-2021-L/finance", project_id="enceladus")
        self.assertEqual(cm.exception.code, "REPO_NOT_REGISTERED")
        self.assertEqual((mints, deps.transport.calls), ([], []))

    def test_a_project_with_several_readable_repos_must_name_one(self):
        reg = _registry(("devops", _entry("NX-2021-L/io-kit")), ("devops", _entry("NX-2021-L/devops")))
        deps, mints = _deps(reg)
        with self.assertRaises(cs.FillError) as cm:
            cs.fill(deps, project_id="devops")
        self.assertEqual(cm.exception.code, "REPO_REQUIRED")
        self.assertEqual(mints, [])

    def test_a_repo_must_be_owner_slash_name(self):
        deps, _ = _deps(ENC)
        with self.assertRaises(cs.FillError) as cm:
            cs.fill(deps, repo="not a repo")
        self.assertEqual(cm.exception.code, "INVALID_INPUT")


class FillTests(unittest.TestCase):
    def test_a_miss_mints_contents_read_on_one_repo_and_stores_one_tarball(self):
        deps, mints = _deps(ENC)
        out = cs.fill(deps, repo="NX-2021-L/enceladus")
        self.assertEqual(mints, ["enceladus"])
        self.assertEqual(out["commit"], SHA)
        self.assertEqual(out["ref"], "v4/main")  # the registry's default_ref, not written in code
        key = f"code-snapshots/NX-2021-L/enceladus/{SHA}.tar.gz"
        self.assertEqual(out["snapshot"]["key"], key)
        self.assertTrue(out["snapshot"]["filled"])
        self.assertEqual(len(deps.s3.uploads), 1)
        self.assertEqual(deps.s3.uploads[0]["key"], key)
        self.assertEqual(deps.s3.uploads[0]["magic"], b"\x1f\x8b")
        self.assertEqual(deps.s3.uploads[0]["extra"]["Metadata"]["commit"], SHA)
        self.assertNotIn(TOKEN, repr(out))

    def test_a_second_read_of_the_same_commit_makes_no_call_beyond_the_ref_lookup(self):
        s3 = FakeS3()
        deps, _ = _deps(ENC, s3=s3)
        cs.fill(deps, repo="NX-2021-L/enceladus")
        t2 = FakeTransport()
        deps2, _ = _deps(ENC, s3=s3, transport=t2)
        out = cs.fill(deps2, repo="NX-2021-L/enceladus")
        self.assertFalse(out["snapshot"]["filled"])
        self.assertEqual(len(t2.calls), 1)
        self.assertIn("/commits/", t2.calls[0][0])
        self.assertEqual(len(s3.uploads), 1)  # one snapshot per commit

    def test_a_new_commit_gets_its_own_snapshot(self):
        s3 = FakeS3()
        cs.fill(_deps(ENC, s3=s3)[0], repo="NX-2021-L/enceladus")
        cs.fill(_deps(ENC, s3=s3, transport=FakeTransport(ref_body=SHA2.encode()))[0], repo="NX-2021-L/enceladus")
        self.assertEqual(len(s3.uploads), 2)

    def test_the_default_branch_is_asked_for_when_the_entry_names_none(self):
        reg = _registry(("track", _entry("NX-2021-L/track")))
        deps, _ = _deps(reg)
        out = cs.fill(deps, repo="NX-2021-L/track")
        self.assertEqual(out["ref"], "HEAD")
        self.assertTrue(deps.transport.calls[0][0].endswith("/commits/HEAD"))

    def test_the_credential_is_not_sent_to_the_redirect_target(self):
        deps, _ = _deps(ENC)
        cs.fill(deps, repo="NX-2021-L/enceladus")
        by_host = {u.split("/")[2]: h for u, h in deps.transport.calls}
        self.assertEqual(by_host["api.github.com"]["Authorization"], f"Bearer {TOKEN}")
        self.assertNotIn("Authorization", by_host["codeload.github.com"])

    def test_the_ref_lookup_uses_the_sha_media_type(self):
        deps, _ = _deps(ENC)
        cs.fill(deps, repo="NX-2021-L/enceladus")
        self.assertEqual(deps.transport.calls[0][1]["Accept"], "application/vnd.github.sha")

    def test_the_only_calls_are_two_reads(self):
        deps, _ = _deps(ENC)
        cs.fill(deps, repo="NX-2021-L/enceladus")
        self.assertEqual(len(deps.transport.calls), 3)  # ref, tarball redirect, signed fetch: all GET
        for url, _h in deps.transport.calls:
            self.assertTrue(url.startswith("https://"))


class FailureTests(unittest.TestCase):
    def test_a_missing_ref_is_404_ref_not_found(self):
        deps, _ = _deps(ENC, transport=FakeTransport(ref_status=404, ref_body=b"{}"))
        with self.assertRaises(cs.FillError) as cm:
            cs.fill(deps, repo="NX-2021-L/enceladus", ref="nope")
        self.assertEqual((cm.exception.status, cm.exception.code), (404, "REF_NOT_FOUND"))
        self.assertEqual(deps.s3.uploads, [])

    def test_a_github_403_is_reported_as_upstream_status_not_an_auth_defect(self):
        deps, _ = _deps(ENC, transport=FakeTransport(ref_status=403, ref_body=b"{}"))
        with self.assertRaises(cs.FillError) as cm:
            cs.fill(deps, repo="NX-2021-L/enceladus")
        self.assertEqual((cm.exception.status, cm.exception.code), (502, "UPSTREAM_GITHUB"))
        self.assertEqual(cm.exception.details["upstream_status"], 403)

    def test_a_ref_with_path_tricks_is_refused_before_any_call(self):
        for bad in ("../x", "-rf", "/etc", "a b", "x" * 300):
            deps, _ = _deps(ENC)
            with self.assertRaises(cs.FillError, msg=bad) as cm:
                cs.fill(deps, repo="NX-2021-L/enceladus", ref=bad)
            self.assertEqual(cm.exception.code, "INVALID_INPUT")
            self.assertEqual(deps.transport.calls, [])

    def test_a_tarball_over_the_limit_is_refused_and_not_stored(self):
        cfg = cs.FillConfig(bucket="jreese-net", prefix="", max_bytes=1000)
        deps, _ = _deps(ENC, config=cfg, transport=FakeTransport(tar_bytes=gzip.compress(os.urandom(4000))))
        with self.assertRaises(cs.FillError) as cm:
            cs.fill(deps, repo="NX-2021-L/enceladus")
        self.assertEqual((cm.exception.status, cm.exception.code), (413, "SNAPSHOT_TOO_LARGE"))
        self.assertEqual(deps.s3.uploads, [])

    def test_a_declared_oversize_is_refused_before_the_body_is_read(self):
        cfg = cs.FillConfig(bucket="jreese-net", prefix="", max_bytes=1000)
        deps, _ = _deps(ENC, config=cfg, transport=FakeTransport(content_length=999999))
        with self.assertRaises(cs.FillError) as cm:
            cs.fill(deps, repo="NX-2021-L/enceladus")
        self.assertEqual(cm.exception.code, "SNAPSHOT_TOO_LARGE")

    def test_a_body_that_is_not_gzip_is_not_stored(self):
        deps, _ = _deps(ENC, transport=FakeTransport(tar_bytes=b"<html>not a tarball</html>"))
        with self.assertRaises(cs.FillError) as cm:
            cs.fill(deps, repo="NX-2021-L/enceladus")
        self.assertEqual(cm.exception.code, "UPSTREAM_GITHUB")
        self.assertEqual(deps.s3.uploads, [])

    def test_a_redirect_to_a_non_github_host_is_refused(self):
        class Evil(FakeTransport):
            def request(self, url, headers, timeout):
                if "/tarball/" in url:
                    self.calls.append((url, dict(headers)))
                    return 302, {"location": "https://evil.example.com/x.tar.gz"}, FakeBody(b"")
                return super().request(url, headers, timeout)

        deps, _ = _deps(ENC, transport=Evil())
        with self.assertRaises(cs.FillError) as cm:
            cs.fill(deps, repo="NX-2021-L/enceladus")
        self.assertEqual(cm.exception.code, "UPSTREAM_GITHUB")
        self.assertFalse(any("evil.example.com" in u for u, _ in deps.transport.calls))

    def test_lookalike_redirect_hosts_are_refused(self):
        for loc in (
            "https://evilgithub.com/x.tar.gz",
            "https://github.com.evil.example/x.tar.gz",
            "https://notgithub.com/x.tar.gz",
            "http://codeload.github.com/x.tar.gz",
            "https://codeload.github.com.evil.example/x",
        ):
            class Lookalike(FakeTransport):
                def request(self, url, headers, timeout, _loc=loc):
                    if "/tarball/" in url:
                        self.calls.append((url, dict(headers)))
                        return 302, {"location": _loc}, FakeBody(b"")
                    return super().request(url, headers, timeout)

            deps, _ = _deps(ENC, transport=Lookalike())
            with self.assertRaises(cs.FillError, msg=loc) as cm:
                cs.fill(deps, repo="NX-2021-L/enceladus")
            self.assertEqual(cm.exception.code, "UPSTREAM_GITHUB", loc)
            self.assertEqual(deps.s3.uploads, [])

    def test_the_github_and_codeload_hosts_are_accepted(self):
        for host in ("codeload.github.com", "github.com"):
            class Ok(FakeTransport):
                def request(self, url, headers, timeout, _h=host):
                    if "/tarball/" in url:
                        self.calls.append((url, dict(headers)))
                        return 302, {"location": f"https://{_h}/o/r/legacy.tar.gz/{SHA}"}, FakeBody(b"")
                    if url.startswith(f"https://{_h}/o/r/legacy"):
                        self.calls.append((url, dict(headers)))
                        return 200, {}, FakeBody(self.tar_bytes)
                    return super().request(url, headers, timeout)

            deps, _ = _deps(ENC, transport=Ok())
            self.assertTrue(cs.fill(deps, repo="NX-2021-L/enceladus")["snapshot"]["filled"])

    def test_the_temp_file_is_removed_on_success_and_on_failure(self):
        import glob

        before = set(glob.glob("/tmp/snapshot-*.tar.gz"))
        cs.fill(_deps(ENC)[0], repo="NX-2021-L/enceladus")
        deps, _ = _deps(ENC, transport=FakeTransport(tar_bytes=b"nope"))
        with self.assertRaises(cs.FillError):
            cs.fill(deps, repo="NX-2021-L/enceladus")
        self.assertEqual(set(glob.glob("/tmp/snapshot-*.tar.gz")), before)


class GrantShapeTests(unittest.TestCase):
    def test_a_head_that_answers_403_without_list_permission_is_a_miss_not_an_error(self):
        class NoList(FakeS3):
            def head_object(self, Bucket, Key):
                err = Exception("forbidden")
                err.response = {"Error": {"Code": "403"}}
                raise err

        deps, _ = _deps(ENC, s3=NoList())
        with self.assertLogs(cs.logger, level=logging.WARNING) as logs:
            out = cs.fill(deps, repo="NX-2021-L/enceladus")
        self.assertTrue(out["snapshot"]["filled"])
        # the denial is logged by name, so a store that never hits is visible
        self.assertTrue(any("head_denied_treated_as_miss" in line for line in logs.output))

    def test_a_real_denial_at_the_write_is_a_500_store_error(self):
        class NoWrite(FakeS3):
            def upload_file(self, *a, **k):
                err = Exception("denied")
                err.response = {"Error": {"Code": "AccessDenied"}}
                raise err

        status, payload = cs.handle(
            {"repo": "NX-2021-L/enceladus"},
            {"auth_mode": "internal-key"},
            mint=lambda r, p: TOKEN,
            env={"AWS_LAMBDA_FUNCTION_NAME": "devops-github-integration-gamma"},
            ddb=object(),
            s3=NoWrite(),
            transport=FakeTransport(),
            code_repos=_RegistryModule(ENC),
        )
        self.assertEqual((status, payload["error"]["code"]), (500, "SNAPSHOT_STORE_ERROR"))

    def test_the_policy_files_grant_only_what_the_fill_uses(self):
        import json

        for plane, prefix, table in (("gamma", "gamma/", "projects-gamma"), ("production", "", "projects")):
            path = os.path.join(HERE, "iam", f"code-snapshots.{plane}.policy.json")
            with open(path, encoding="utf-8") as fh:
                wrapper = json.load(fh)
            stmts = wrapper["PolicyDocument"]["Statement"]
            actions = sorted(a for st in stmts for a in st["Action"])
            self.assertEqual(actions, ["dynamodb:GetItem", "dynamodb:Scan", "s3:GetObject", "s3:PutObject"])
            resources = sorted(st["Resource"] for st in stmts)
            self.assertEqual(
                resources,
                sorted([
                    f"arn:aws:s3:::jreese-net/{prefix}code-snapshots/*",
                    f"arn:aws:dynamodb:us-west-2:356364570033:table/{table}",
                ]),
            )
            self.assertEqual(wrapper["PolicyName"], "devops-github-integration-code-snapshots")
            self.assertEqual(
                wrapper["RoleName"],
                "devops-github-integration-lambda-role" + ("-gamma" if plane == "gamma" else ""),
            )
            self.assertNotIn("secretsmanager", json.dumps(wrapper["PolicyDocument"]))

    def test_a_registry_read_that_is_denied_fails_closed_before_any_github_call(self):
        class DeniedCodeRepos(_RegistryModule):
            def load_registry(self, ddb, table):
                raise RuntimeError("AccessDeniedException")

        mints = []
        transport = FakeTransport()
        status, payload = cs.handle(
            {"repo": "NX-2021-L/enceladus"},
            {"auth_mode": "internal-key"},
            mint=lambda r, p: mints.append(r) or TOKEN,
            env={"AWS_LAMBDA_FUNCTION_NAME": "devops-github-integration"},
            ddb=object(),
            s3=FakeS3(),
            transport=transport,
            code_repos=DeniedCodeRepos(ENC),
        )
        self.assertEqual((status, payload["error"]["code"]), (500, "SNAPSHOT_STORE_ERROR"))
        self.assertEqual((mints, transport.calls), ([], []))

    def test_an_unknown_function_name_fails_closed_instead_of_defaulting_to_production(self):
        for name in ("something-else", "", "devops-github-integration-beta"):
            with self.assertRaises(cs.FillError) as cm:
                cs.config_from_env({}, name)
            self.assertEqual(cm.exception.code, "PLANE_UNKNOWN")
            with self.assertRaises(cs.FillError):
                cs.projects_table_name({}, name)

    def test_the_route_refuses_with_a_500_on_an_unknown_plane_and_makes_no_call(self):
        transport = FakeTransport()
        status, payload = cs.handle(
            {"repo": "NX-2021-L/enceladus"},
            {"auth_mode": "internal-key"},
            mint=lambda r, p: TOKEN,
            env={"AWS_LAMBDA_FUNCTION_NAME": "other"},
            ddb=object(),
            s3=FakeS3(),
            transport=transport,
            code_repos=_RegistryModule(ENC),
        )
        self.assertEqual((status, payload["error"]["code"]), (500, "PLANE_UNKNOWN"))
        self.assertEqual(transport.calls, [])


class PlaneTests(unittest.TestCase):
    def test_gamma_writes_only_under_its_own_prefix(self):
        cfg = cs.config_from_env({}, "devops-github-integration-gamma")
        self.assertEqual(cfg.prefix, "gamma/")
        deps, _ = _deps(ENC, config=cfg)
        out = cs.fill(deps, repo="NX-2021-L/enceladus")
        self.assertTrue(out["snapshot"]["key"].startswith("gamma/code-snapshots/"))

    def test_a_gamma_function_set_to_the_production_prefix_fails_closed(self):
        with self.assertRaises(cs.FillError) as cm:
            cs.config_from_env({"S3_ENV_PREFIX": ""}, "devops-github-integration-gamma")
        self.assertEqual(cm.exception.code, "PLANE_PREFIX_MISMATCH")

    def test_production_set_to_the_gamma_prefix_fails_closed(self):
        with self.assertRaises(cs.FillError):
            cs.config_from_env({"S3_ENV_PREFIX": "gamma/"}, "devops-github-integration")

    def test_production_uses_the_bare_prefix_and_the_plain_projects_table(self):
        cfg = cs.config_from_env({}, "devops-github-integration")
        self.assertEqual((cfg.prefix, cfg.snapshot_root()), ("", "code-snapshots/"))
        self.assertEqual(cs.projects_table_name({}, "devops-github-integration"), "projects")
        self.assertEqual(cs.projects_table_name({}, "devops-github-integration-gamma"), "projects-gamma")

    def test_snapshot_keys_cannot_climb_out_of_the_prefix(self):
        cfg = cs.FillConfig(bucket="b", prefix="gamma/")
        for repo in ("../x/y", "a/..", "a/b/c", ""):
            with self.assertRaises(cs.FillError):
                cs.snapshot_key(cfg, repo, SHA)
        with self.assertRaises(cs.FillError):
            cs.snapshot_key(cfg, "a/b", "not-a-sha")


class RouteTests(unittest.TestCase):
    def _handle(self, body, claims=None, **kw):
        mints = []

        def mint(repos, perms):
            mints.append((list(repos), dict(perms)))
            return TOKEN

        kw.setdefault("transport", FakeTransport())
        kw.setdefault("s3", FakeS3())
        status, payload = cs.handle(
            body,
            claims if claims is not None else {"auth_mode": "internal-key"},
            mint=mint,
            env={"AWS_LAMBDA_FUNCTION_NAME": "devops-github-integration-gamma"},
            ddb=object(),
            code_repos=_RegistryModule(ENC),
            **kw,
        )
        return status, payload, mints

    def test_the_route_asks_the_shared_mint_for_contents_read_on_one_repo_and_nothing_else(self):
        status, payload, mints = self._handle({"repo": "NX-2021-L/enceladus"})
        self.assertEqual(status, 200)
        self.assertEqual(mints, [(["enceladus"], {"contents": "read"})])
        self.assertTrue(payload["snapshot"]["key"].startswith("gamma/code-snapshots/NX-2021-L/enceladus/"))
        self.assertNotIn(TOKEN, repr(payload))

    def test_the_scope_the_route_asks_for_is_one_the_shared_mint_accepts_and_a_write_is_not_in_it(self):
        from enceladus_shared import github_app_auth as gha

        scope = gha.normalize_scope({"repositories": ["enceladus"], "permissions": {"contents": "read"}})
        self.assertEqual(scope.permission_map(), {"contents": "read"})  # no write permission is requested
        self.assertEqual(scope.repositories, ("enceladus",))

    def test_only_internal_callers_may_fill(self):
        status, payload, mints = self._handle({"repo": "NX-2021-L/enceladus"}, claims={"sub": "someone"})
        self.assertEqual((status, mints), (403, []))

    def test_an_excluded_repo_is_a_403_through_the_route(self):
        reg = _registry(("mom", _entry("NX-2021-L/nana", "excluded", tied_to_other_people=True)))
        status, payload, mints = (lambda r: r)(self._route_with(reg, {"repo": "NX-2021-L/nana"}))
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"]["code"], "REPO_EXCLUDED")
        self.assertEqual(mints, [])

    def _route_with(self, reg, body):
        mints = []
        status, payload = cs.handle(
            body,
            {"auth_mode": "internal-key"},
            mint=lambda r, p: mints.append((r, p)) or TOKEN,
            env={"AWS_LAMBDA_FUNCTION_NAME": "devops-github-integration"},
            ddb=object(),
            s3=FakeS3(),
            transport=FakeTransport(),
            code_repos=_RegistryModule(reg),
        )
        return status, payload, mints

    def test_bad_bodies_are_400(self):
        for body in (None, [], {"bogus": 1}, {"repo": 5}):
            self.assertEqual(self._handle(body)[0], 400, body)

    def test_a_store_failure_is_a_500_that_names_no_internals(self):
        class Broken(FakeS3):
            def upload_file(self, *a, **k):
                raise RuntimeError("secret detail AccessDenied arn:aws:iam::123")

        status, payload, _ = self._handle({"repo": "NX-2021-L/enceladus"}, s3=Broken())
        self.assertEqual(status, 500)
        self.assertNotIn("arn:aws", repr(payload))
        self.assertNotIn(TOKEN, repr(payload))

    def test_the_log_never_holds_the_token(self):
        with self.assertLogs(cs.logger, level=logging.INFO) as logs:
            self._handle({"repo": "NX-2021-L/enceladus"})
        self.assertNotIn(TOKEN, "\n".join(logs.output))


class _RegistryModule:
    """code_repos with the DynamoDB readers answered from a built registry."""

    def __init__(self, registry):
        self._reg = registry

    def __getattr__(self, name):
        return getattr(code_repos, name)

    def load_project_entries(self, ddb, table, project_id):
        return [v["entry"] for v in self._reg.values() if v["project_id"] == project_id]

    def load_registry(self, ddb, table):
        return self._reg


class HandlerWiringTests(unittest.TestCase):
    def test_the_lambda_handler_routes_the_path_to_the_fill_and_the_mint_stays_scoped(self):
        import importlib.util

        os.environ.setdefault("GITHUB_APP_ID", "12345")
        os.environ.setdefault("GITHUB_INSTALLATION_ID", "67890")
        spec = importlib.util.spec_from_file_location("gi_code_snapshot_wiring", os.path.join(HERE, "lambda_function.py"))
        gi = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gi)
        seen = {}

        def fake_handle(body, claims, **kw):
            seen["mint"] = kw["mint"]
            seen["body"] = body
            return 200, {"success": True}

        from unittest.mock import patch

        event = {
            "requestContext": {"http": {"method": "POST", "path": "/api/v1/github/code/snapshot"}},
            "headers": {"x-coordination-internal-key": "k"},
            "body": '{"repo":"NX-2021-L/enceladus"}',
        }
        with patch.object(gi, "COORDINATION_INTERNAL_API_KEYS", ("k",)), patch.object(gi.code_snapshot, "handle", fake_handle):
            resp = gi.lambda_handler(event, None)
        self.assertEqual(resp["statusCode"], 200)
        self.assertEqual(seen["body"], {"repo": "NX-2021-L/enceladus"})
        self.assertIs(seen["mint"], gi._get_installation_token)


if __name__ == "__main__":
    unittest.main()
