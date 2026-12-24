"""Tests for component_ownership (ENC-TSK-U25-0A to 0D). No network, no AWS.

The last class holds the proposed claim sets of the Enceladus census (DOC-18F515306ABA,
option A for the PWA, option X for CloudFormation) and checks them against the tracked
files of the commit this stage was built on. It reads them with local git and is skipped
where that commit is not available.
"""

import itertools
import os
import subprocess
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import component_ownership as co  # noqa: E402

R = "NX-2021-L/enceladus"
X = "NX-2021-L/secret"
REPOS = {
    R.lower(): {"project_id": "enceladus", "entry": {"repo": R, "read_class": "readable"}},
    X.lower(): {"project_id": "nana", "entry": {"repo": X, "read_class": "excluded"}},
}
FILES = {R: [
    "README.md", "tools/a.py", "tools/elr/cli.py", "tools/elr/sub/x.py",
    "backend/lambda/foo/lambda_function.py", "backend/lambda/bar/lambda_function.py",
    "docs/guide.md",
]}


def c(pattern, repo=R):
    return f"{repo}:{pattern}"


def row(cid, claims=None, **extra):
    out = {
        "component_id": cid, "project_id": "enceladus", "component_class": "physical",
        "transition_type": "code", "required_transition_type": "code",
    }
    if claims is not None:
        out["ownership_claims"] = claims
    out.update(extra)
    return out


def doc(cid, claims=None, **extra):
    return row(cid, claims, component_class="meta", required_transition_type="documentation", **extra)


def manifest(rows, repo=R, companions=None):
    return co.compile_manifest(repo, rows, companions)


def run(after, before=(), existing=(), docs=(), files=FILES, repos=REPOS):
    manifests = [manifest(existing, R), manifest(existing, X)]
    return co.validate_rows(after, list(before), manifests, list(docs), repos, files)


def codes(result):
    return [p["code"] for p in result[0]]


class ParserTests(unittest.TestCase):
    def test_every_form_and_the_root_forms(self):
        cases = [
            (c("dir/**"), "dir", "tree"),
            (c("a/b/*"), "a/b", "dir"),
            (c("a/b.py"), "a/b.py", "file"),
            (c("**"), "", "tree"),
            (c("*"), "", "dir"),
            (c("README.md"), "README.md", "file"),
        ]
        for raw, path, form in cases:
            with self.subTest(raw=raw):
                claim = co.parse_claim(raw)
                self.assertEqual((claim.repo, claim.path, claim.form), (R, path, form))
                self.assertEqual(str(claim), raw)

    def test_brackets_dollar_question_mark_spaces_and_colons_are_ordinary(self):
        for name in ("app/[id]/page.tsx", "routes/$slug.ts", "a b/c d.md", "what?.txt", "a:b.txt"):
            with self.subTest(name=name):
                claim = co.parse_claim(c(name))
                self.assertEqual(claim.path, name)
                self.assertTrue(co.claim_matches(claim, name))
        self.assertTrue(co.claim_matches(c("app/[id]/**"), "app/[id]/page.tsx"))
        self.assertFalse(co.claim_matches(c("app/[id]/**"), "app/i/page.tsx"))

    def test_refusals(self):
        bad = [
            None, 3, "", "dir/**", "noslash:dir/**", ":a.py", "a/b/c:x", "../x:y", "owner/repo",
            c(""), c("/a"), c("a/"), c("a//b"), c("."), c(".."), c("a/./b"), c("a/../b"),
            c("a\\b"), c("*.py"), c("a*/b"), c("a/*/b"), c("a/**/b"), c("**/a"), c("a/***"),
            c("/*"), c("/**"), c("a//*"), c("**/*"), c("*/**"),
        ]
        for raw in bad:
            with self.subTest(raw=raw):
                with self.assertRaises(co.ClaimError) as caught:
                    co.parse_claim(raw)
                self.assertEqual(caught.exception.code, "CLAIM_SYNTAX")

    def test_repository_without_case_path_with_case(self):
        self.assertTrue(co.claims_overlap("nx-2021-l/ENCELADUS:a.py", c("a.py")))
        self.assertFalse(co.claims_overlap(c("A.py"), c("a.py")))
        self.assertFalse(co.claims_overlap(c("**"), "NX-2021-L/other:a.py"))
        self.assertEqual(co.canonical_claims(["nx-2021-l/enceladus:z", c("a/**")], REPOS), [c("a/**"), c("z")])


class OverlapTests(unittest.TestCase):
    """The string rule against brute force: two claims overlap exactly when some path of
    a generated tree matches both. Segment names share a prefix on purpose."""

    SEGMENTS = ("a", "ab")

    @classmethod
    def setUpClass(cls):
        def paths(depth):
            return ["/".join(p) for p in itertools.product(cls.SEGMENTS, repeat=depth)]

        cls.universe = [p for depth in range(1, 5) for p in paths(depth)]
        claims = [c("**"), c("*")]
        for depth in range(1, 4):
            for path in paths(depth):
                claims += [c(f"{path}/**"), c(f"{path}/*"), c(path)]
        cls.claims = claims

    def test_rule_and_matching_agree_for_every_pair_in_both_orders(self):
        matched = {
            raw: {p for p in self.universe if co.claim_matches(raw, p)} for raw in self.claims
        }
        for a, b in itertools.product(self.claims, repeat=2):
            expected = bool(matched[a] & matched[b])
            if co.claims_overlap(a, b) is not expected:
                self.fail(f"claims_overlap({a!r}, {b!r}) is not {expected}")

    def test_the_owner_index_agrees_with_matching(self):
        for raw in self.claims:
            built = {"claims": [{"claim": raw, "component_id": "comp-x"}], "companions": []}
            for owner in co.owners_of(built, self.universe):
                self.assertEqual(owner["component_id"] is not None, co.claim_matches(raw, owner["path"]),
                                 (raw, owner["path"]))

    def test_contract_examples(self):
        self.assertTrue(co.claims_overlap(c("a/**"), c("a/b/*")))
        self.assertFalse(co.claims_overlap(c("a/*"), c("a/b/**")))
        self.assertTrue(co.claims_overlap(c("a/*"), c("a/x.py")))


class ManifestTests(unittest.TestCase):
    ROWS = [
        row("comp-a", [c("tools/*"), c("docs/**")]),
        row("comp-b", [c("tools/elr/**"), "NX-2021-L/other:**"]),
        row("comp-legacy"),
    ]
    COMPANIONS = [{"path": "z/dict.json", "rule": "3.11"}, {"path": "a.json", "rule": "r"}]

    def test_shape(self):
        built = manifest(self.ROWS, companions=self.COMPANIONS)
        self.assertEqual(built["component_id"], "ownership-manifest#nx-2021-l/enceladus")
        self.assertEqual(built["record_kind"], "ownership_manifest")
        self.assertEqual(built["claims"], [
            {"claim": c("docs/**"), "component_id": "comp-a"},
            {"claim": c("tools/*"), "component_id": "comp-a"},
            {"claim": c("tools/elr/**"), "component_id": "comp-b"},
        ])
        self.assertEqual(built["companions"], ["a.json", "z/dict.json"])
        for absent in ("compiled_at", "project_id", "category"):
            self.assertNotIn(absent, built)

    def test_hash_is_the_documented_one_and_ignores_order_and_compiled_at(self):
        first = manifest(self.ROWS, companions=self.COMPANIONS)
        again = manifest(list(reversed(self.ROWS)), companions=list(reversed(self.COMPANIONS)))
        self.assertEqual(first["manifest_hash"], again["manifest_hash"])
        self.assertEqual(
            co.manifest_hash(R.upper(), first["claims"], first["companions"]), first["manifest_hash"])
        import hashlib
        small = manifest([row("comp-a", [c("a")])], companions=["b"])
        text = ('{"claims":[["NX-2021-L/enceladus:a","comp-a"]],"companions":["b"],'
                '"repo":"nx-2021-l/enceladus","v":1}')
        self.assertEqual(small["manifest_hash"], hashlib.sha256(text.encode()).hexdigest())

    def test_a_companion_change_or_a_claim_change_changes_the_hash(self):
        base = manifest(self.ROWS, companions=self.COMPANIONS)
        self.assertNotEqual(base["manifest_hash"], manifest(self.ROWS)["manifest_hash"])
        self.assertNotEqual(base["manifest_hash"], manifest(self.ROWS[:1], companions=self.COMPANIONS)["manifest_hash"])
        self.assertEqual(co.with_companions(base, []), manifest(self.ROWS))

    def test_who_contributes(self):
        rows = [
            row("comp-archived", [c("a")], lifecycle_status="archived"),
            row("comp-archived-status", [c("b")], status="archived"),
            row("cprop-1", [c("d")], record_kind="proposal"),
            row("comp-proposed", [c("e")], lifecycle_status="proposed"),
            row("comp-deprecated", [c("f")], lifecycle_status="deprecated", status="deprecated"),
            manifest([row("comp-a", [c("g")])]),
        ]
        self.assertEqual([x["component_id"] for x in manifest(rows)["claims"]], ["comp-deprecated"])

    def test_a_stored_claim_that_does_not_parse_is_not_dropped(self):
        with self.assertRaises(co.ClaimError):
            manifest([row("comp-a", ["nonsense"])])

    def test_apply_changes_equals_compiling_the_new_rows(self):
        before = manifest(self.ROWS, companions=self.COMPANIONS)
        after = co.apply_changes(before, [
            {"component_id": "comp-a", "action": "set_claims", "ownership_claims": [c("docs/**"), "NX-2021-L/other:q"]},
            {"component_id": "comp-new", "action": "create", "ownership_claims": [c("tools/a.py")]},
            {"component_id": "comp-b"},
        ])
        rows = [row("comp-a", [c("docs/**")]), self.ROWS[1], row("comp-new", [c("tools/a.py")])]
        self.assertEqual(after, manifest(rows, companions=self.COMPANIONS))
        released = co.apply_changes(before, [{"component_id": "comp-b", "ownership_claims": []}])
        self.assertEqual({x["component_id"] for x in released["claims"]}, {"comp-a"})

    def test_owners_of(self):
        built = manifest(self.ROWS, companions=["docs/guide.md"])
        self.assertEqual(co.owners_of(built, ["docs/guide.md", "tools/elr/sub/x.py", "nowhere"]), [
            {"path": "docs/guide.md", "component_id": "comp-a", "claim": c("docs/**"), "companion": True},
            {"path": "tools/elr/sub/x.py", "component_id": "comp-b", "claim": c("tools/elr/**"), "companion": False},
            {"path": "nowhere", "component_id": None, "claim": None, "companion": False},
        ])

    def test_delta(self):
        before = manifest([row("comp-a", [c("tools/**")])])
        after = manifest([row("comp-a", [c("tools/*")]), row("comp-b", [c("tools/elr/*"), c("README.md")])])
        delta = co.ownership_delta(before, after, FILES[R])
        self.assertEqual(delta["files_total"], len(FILES[R]))
        self.assertEqual(delta["newly_owned"], [
            {"path": "README.md", "component_id": "comp-b"},
            {"path": "tools/elr/cli.py", "component_id": "comp-b"},
        ])
        self.assertEqual(delta["released"], [
            {"path": "tools/elr/cli.py", "component_id": "comp-a"},
            {"path": "tools/elr/sub/x.py", "component_id": "comp-a"},
        ])
        self.assertIn("tools/elr/sub/x.py", delta["unowned"])
        self.assertNotIn("tools/a.py", delta["unowned"])


class ValidatorTests(unittest.TestCase):
    def test_a_clean_create_has_no_problem(self):
        self.assertEqual(run([row("comp-a", [c("tools/**")])]), ([], []))

    def test_claim_syntax(self):
        result = run([row("comp-a", [c("*.py"), c("tools/**")])])
        self.assertEqual(codes(result), ["CLAIM_SYNTAX"])
        self.assertEqual(result[0][0]["claim"], c("*.py"))
        self.assertEqual(codes(run([row("comp-a", "tools/**")])), ["CLAIM_SYNTAX"])

    def test_repo_unknown(self):
        self.assertEqual(codes(run([row("comp-a", ["o/unregistered:**"])])), ["CLAIM_REPO_UNKNOWN"])

    def test_self_overlap_and_a_duplicate(self):
        self.assertEqual(codes(run([row("comp-a", [c("tools/**"), c("tools/a.py")])])), ["CLAIM_SELF_OVERLAP"])
        self.assertEqual(codes(run([row("comp-a", [c("docs/**"), c("docs/**")])])), ["CLAIM_SELF_OVERLAP"])

    def test_overlap_with_an_existing_component(self):
        result = run([row("comp-b", [c("tools/elr/**")])], existing=[row("comp-a", [c("tools/**")])])
        self.assertEqual(codes(result), ["CLAIM_OVERLAP"])
        problem = result[0][0]
        self.assertEqual(problem["claim"], c("tools/elr/**"))
        self.assertEqual(problem["component_id"], "comp-b")
        self.assertEqual(problem["conflicts_with"], {"component_id": "comp-a", "claim": c("tools/**")})

    def test_overlap_between_two_rows_of_one_write_is_reported_once(self):
        result = run([row("comp-a", [c("tools/**")]), row("comp-b", [c("tools/a.py")])])
        self.assertEqual(codes(result), ["CLAIM_OVERLAP"])

    def test_a_write_that_moves_a_claim_between_two_components_is_clean(self):
        stored = [row("comp-a", [c("tools/**")]), row("comp-b", [c("docs/**")])]
        after = [row("comp-a", [c("tools/*")]), row("comp-b", [c("docs/**"), c("tools/elr/**")])]
        self.assertEqual(codes(run(after, before=stored, existing=stored)), [])

    def test_path_not_found_for_each_form(self):
        for pattern in ("nothing/**", "nothing/*", "tools/nope.py", "tools", "backend/*", "tool/**"):
            with self.subTest(pattern=pattern):
                self.assertEqual(codes(run([row("comp-a", [c(pattern)])])), ["CLAIM_PATH_NOT_FOUND"])
        for pattern in ("**", "*", "backend/**", "tools/*", "backend/lambda/foo/*"):
            with self.subTest(pattern=pattern):
                self.assertEqual(codes(run([row("comp-a", [c(pattern)])])), [])

    def test_an_unreadable_repository_fails_closed(self):
        for files in ({}, {R: None}):
            with self.subTest(files=files):
                result = run([row("comp-a", [c("tools/**"), c("docs/**")])], files=files)
                self.assertEqual(codes(result), ["OWNERSHIP_TREE_UNAVAILABLE"])
                self.assertEqual(result[0][0]["repo"], R)
        self.assertEqual(co.problem_status("OWNERSHIP_TREE_UNAVAILABLE"), 503)

    def test_an_excluded_repository_is_not_checked_and_says_so(self):
        result = run([row("comp-a", [c("anything/**", X)])], files={})
        self.assertEqual(result[0], [])
        warning = result[1][0]
        self.assertEqual((warning["code"], warning["existence"], warning["repo"]),
                         ("EXISTENCE_NOT_CHECKED", "not_checked", X))
        with mock.patch.object(co, "REFUSE_UNVERIFIED_CLAIMS", True):
            self.assertEqual(codes(run([row("comp-a", [c("anything/**", X)])], files={})), ["CLAIM_PATH_NOT_FOUND"])

    def test_an_excluded_repository_is_still_checked_for_overlap(self):
        result = run([row("comp-b", [c("a/b", X)])], existing=[row("comp-a", [c("a/**", X)])])
        self.assertEqual(codes(result), ["CLAIM_OVERLAP"])

    def test_claims_required_by_class(self):
        self.assertEqual(codes(run([row("comp-a")])), ["CLAIMS_REQUIRED"])
        self.assertEqual(codes(run([row("comp-a", [])])), ["CLAIMS_REQUIRED"])
        external = row("comp-e", component_class="external", required_transition_type="external_deploy")
        self.assertEqual(codes(run([external])), [])

    def test_no_code_is_documentation_only_for_a_meta_component(self):
        meta = row("comp-m", required_transition_type="no_code", component_class="meta")
        plain = row("comp-p", required_transition_type="no_code")
        del plain["component_class"]
        self.assertEqual(co.ownership_class(meta), "documentation")
        self.assertEqual(co.ownership_class(plain), "code")
        self.assertEqual(codes(run([meta])), [])
        self.assertEqual(codes(run([plain])), ["CLAIMS_REQUIRED"])
        self.assertEqual(codes(run([dict(plain, ownership_claims=[c("docs/**")])])), [])
        self.assertEqual(codes(run([dict(meta, ownership_claims=[c("docs/**")])])), ["DOCUMENTATION_CLAIM"])

    def test_class_falls_back_to_transition_type(self):
        self.assertEqual(co.ownership_class({"transition_type": "documentation"}), "documentation")
        self.assertEqual(co.ownership_class({"transition_type": "external_deploy"}), "external")
        self.assertEqual(co.ownership_class({"transition_type": "lambda_deploy"}), "code")
        self.assertEqual(co.ownership_class({}), "code")

    def test_documentation_claim(self):
        self.assertEqual(codes(run([doc("comp-d", [c("docs/**")])])), ["DOCUMENTATION_CLAIM"])

    def test_second_documentation_component(self):
        docs = [doc("comp-d1")]
        result = run([doc("comp-d2")], docs=docs)
        self.assertEqual(codes(result), ["DOCUMENTATION_DUPLICATE"])
        self.assertEqual(result[0][0]["conflicts_with"], {"component_id": "comp-d1"})
        self.assertEqual(codes(run([doc("comp-d2"), doc("comp-d3")])), ["DOCUMENTATION_DUPLICATE"])
        self.assertEqual(codes(run([doc("comp-d2", project_id="devops")], docs=docs)), [])

    def test_archived_deprecated_and_proposal_rows_do_not_count(self):
        docs = [doc("comp-1", status="deprecated"), doc("comp-2", lifecycle_status="archived"),
                doc("cprop-3", record_kind="proposal"), row("comp-code", [c("docs/**")])]
        self.assertEqual(codes(run([doc("comp-d")], docs=docs)), [])

    def test_several_problems_come_at_once_in_the_contract_order(self):
        after = [
            doc("comp-d", [c("docs/**")]),
            row("comp-n"),
            row("comp-x", ["bad", "o/unknown:**", c("tools/**"), c("tools/a.py"), c("gone/**")]),
        ]
        result = run(after, existing=[row("comp-a", [c("tools/elr/**")])], docs=[doc("comp-d0")])
        self.assertEqual(codes(result), [
            "CLAIM_SYNTAX", "CLAIM_REPO_UNKNOWN", "CLAIM_SELF_OVERLAP", "CLAIM_OVERLAP",
            "CLAIM_PATH_NOT_FOUND", "CLAIMS_REQUIRED", "DOCUMENTATION_CLAIM", "DOCUMENTATION_DUPLICATE",
        ])
        for problem in result[0]:
            self.assertTrue(problem["message"] and problem["field"])

    def test_a_missing_manifest_is_an_error_not_a_pass(self):
        with self.assertRaises(ValueError):
            co.validate_rows([row("comp-a", [c("tools/**")])], [], {}, [], REPOS, FILES)

    def test_plain_repository_names_and_a_manifest_mapping(self):
        result = co.validate_rows([row("comp-a", [c("tools/**")])], [], {R: manifest([])}, [], [R], FILES)
        self.assertEqual(result, ([], []))

    def test_repo_dir_warning(self):
        def warn(repo_dir, claims):
            result = run([row("comp-a", claims, component_repo_dir=repo_dir)])
            self.assertEqual(result[0], [])
            return [w["code"] for w in result[1]]

        self.assertEqual(warn("docs", [c("tools/*")]), ["REPO_DIR_UNCLAIMED"])
        self.assertEqual(warn("tool", [c("tools/*")]), ["REPO_DIR_UNCLAIMED"])
        for repo_dir, claims in (("tools", [c("tools/*")]), ("tools/elr", [c("tools/**")]),
                                 ("backend/lambda", [c("backend/lambda/foo/**")]),
                                 ("README.md", [c("README.md")]), ("meta:comp-a", [c("tools/*")])):
            with self.subTest(repo_dir=repo_dir):
                self.assertEqual(warn(repo_dir, claims), [])


class LegacyRowTests(unittest.TestCase):
    """An edit is refused only for a problem it creates (contract section 6)."""

    def edit(self, before, existing=(), docs=(), files=None, **changes):
        after = dict(before, **changes)
        return run([after], before=[before], existing=existing, docs=docs,
                   files=FILES if files is None else files)

    def test_a_legacy_code_row_stays_editable(self):
        before = row("comp-a")
        self.assertEqual(codes(self.edit(before, transition_type="documentation")), [])
        self.assertEqual(codes(self.edit(before, required_transition_type="external_deploy")), [])
        self.assertEqual(codes(self.edit(before, lifecycle_status="deprecated")), [])
        self.assertEqual(codes(self.edit(before, ownership_claims=[])), [])

    def test_touching_class_or_project_ends_the_legacy_pass(self):
        before = row("comp-a")
        self.assertEqual(codes(self.edit(before, component_class="external")), ["CLAIMS_REQUIRED"])
        self.assertEqual(codes(self.edit(before, project_id="devops")), ["CLAIMS_REQUIRED"])

    def test_removing_the_claims_of_a_row_that_had_them(self):
        before = row("comp-a", [c("tools/**")])
        self.assertEqual(codes(self.edit(before, ownership_claims=[])), ["CLAIMS_REQUIRED"])

    def test_added_claims_are_judged(self):
        self.assertEqual(codes(self.edit(row("comp-a"), ownership_claims=[c("gone/**")])), ["CLAIM_PATH_NOT_FOUND"])

    def test_claims_already_held_are_not_judged_again(self):
        before = row("comp-a", [c("gone/**"), c("tools/**")])
        self.assertEqual(codes(self.edit(before, transition_type="external_deploy", files={})), [])
        result = self.edit(before, ownership_claims=[c("gone/**"), c("tools/**"), c("docs/**")])
        self.assertEqual(codes(result), [])
        self.assertEqual(codes(self.edit(before, ownership_claims=before["ownership_claims"] + [c("no/**")])),
                         ["CLAIM_PATH_NOT_FOUND"])

    def test_the_trees_to_read(self):
        before = row("comp-a", [c("tools/**")])
        same = dict(before, transition_type="documentation")
        more = dict(before, ownership_claims=[c("tools/**"), c("docs/**"), c("x", X), "o/unknown:**"])
        self.assertEqual(co.repos_needing_files([same], [before], REPOS), [])
        self.assertEqual(co.repos_needing_files([more], [before], REPOS), [R])

    def test_retyping_to_documentation_with_claims_creates_the_problem(self):
        before = row("comp-a", [c("tools/**")])
        result = self.edit(before, required_transition_type="documentation")
        self.assertEqual(codes(result), ["DOCUMENTATION_CLAIM"])

    def test_an_existing_documentation_duplicate_does_not_freeze_the_row(self):
        before = doc("comp-d2")
        docs = [doc("comp-d1"), before]
        self.assertEqual(codes(self.edit(before, docs=docs, description="x")), [])
        self.assertEqual(codes(self.edit(before, docs=docs, project_id="devops")), [])
        self.assertEqual(codes(self.edit(before, docs=[doc("comp-d3", project_id="devops")], project_id="devops")),
                         ["DOCUMENTATION_DUPLICATE"])

    def test_a_type_change_into_the_code_class_needs_claims(self):
        for before in (doc("comp-a"), row("comp-a", required_transition_type="external_deploy")):
            with self.subTest(required=before["required_transition_type"]):
                self.assertEqual(codes(self.edit(before, required_transition_type="github_pr_deploy")),
                                 ["CLAIMS_REQUIRED"])

    def test_a_type_change_out_of_or_inside_the_code_class_needs_none(self):
        before = row("comp-a")
        for required in ("documentation", "external_deploy", "code_only", "lambda_deploy"):
            with self.subTest(required=required):
                self.assertEqual(codes(self.edit(before, required_transition_type=required)), [])

    def test_a_type_change_to_documentation_cannot_make_a_second_one(self):
        before = row("comp-a")
        docs = [doc("comp-d1")]
        self.assertEqual(codes(self.edit(before, docs=docs, required_transition_type="documentation")),
                         ["DOCUMENTATION_DUPLICATE"])
        self.assertEqual(codes(self.edit(before, docs=[doc("comp-d3", project_id="devops")],
                                         required_transition_type="documentation")), [])

    def test_a_type_change_inside_the_documentation_class_keeps_the_pass(self):
        before = dict(doc("comp-d2"), required_transition_type="no_code", transition_type="no_code")
        docs = [doc("comp-d1"), before]
        self.assertEqual(codes(self.edit(before, docs=docs, required_transition_type="documentation")), [])

    def test_a_restore_cannot_make_a_second_documentation_component(self):
        for field, value in (("status", "deprecated"), ("lifecycle_status", "deprecated"),
                             ("status", "archived"), ("lifecycle_status", "archived")):
            before = doc("comp-d2", **{field: value})
            with self.subTest(field=field, value=value):
                self.assertEqual(codes(self.edit(before, docs=[doc("comp-d1"), before], **{field: "active"})),
                                 ["DOCUMENTATION_DUPLICATE"])
                self.assertEqual(codes(self.edit(before, docs=[before], **{field: "active"})), [])
                self.assertEqual(codes(self.edit(before, docs=[doc("comp-d1"), before], description="x")), [])

    def test_restoring_a_code_row_that_never_had_claims_passes(self):
        for field, value in (("status", "deprecated"), ("status", "archived"), ("lifecycle_status", "archived")):
            with self.subTest(field=field, value=value):
                self.assertEqual(codes(self.edit(row("comp-a", **{field: value}), **{field: "active"})), [])

    def test_an_archive_releases_and_a_restore_is_judged_as_new(self):
        live = row("comp-a", [c("tools/**")])
        self.assertEqual(codes(self.edit(live, lifecycle_status="archived", files={})), [])
        archived = dict(live, lifecycle_status="archived")
        taken = [row("comp-b", [c("tools/a.py")])]
        self.assertEqual(codes(self.edit(archived, existing=taken, lifecycle_status="production")),
                         ["CLAIM_OVERLAP"])


class ProposalAndCompanionTests(unittest.TestCase):
    def test_only_an_overlap_with_an_untouched_component_waits_for_approval(self):
        after = [row("cprop-new", [c("tools/**")]), row("comp-b", [c("tools/a.py"), c("docs/**")]), row("comp-n")]
        problems, _ = run(after, existing=[row("comp-a", [c("docs/guide.md")])])
        refusing, pending = co.split_proposal_problems(problems, ["cprop-new", "comp-b", "comp-n"])
        self.assertEqual([p["conflicts_with"]["component_id"] for p in pending], ["comp-a"])
        self.assertEqual(sorted(p["code"] for p in refusing), ["CLAIMS_REQUIRED", "CLAIM_OVERLAP"])

    def test_companion_entries(self):
        clean, problems = co.validate_companion_entries(
            [{"path": "b/dict.json", "rule": "3.11"}, {"path": "a.md", "rule": " r ", "added_by": "x"}])
        self.assertEqual(problems, [])
        self.assertEqual(clean, [{"path": "a.md", "rule": "r"}, {"path": "b/dict.json", "rule": "3.11"}])
        bad = [{"path": "a/**", "rule": "r"}, {"path": "a/*", "rule": "r"}, {"path": "/a", "rule": "r"},
               {"path": "a"}, {"rule": "r"}, "a", {"path": "d", "rule": "r"}, {"path": "d", "rule": "r"}]
        _, problems = co.validate_companion_entries(bad)
        self.assertEqual(len(problems), 7)
        self.assertEqual(co.validate_companion_entries(None)[1][0]["field"], "entries")


# ---------------------------------------------------------------------------
# The census manifest (DOC-18F515306ABA) against the real tree
# ---------------------------------------------------------------------------

BASE_COMMIT = "e9227b7c"

# Lambda directories owned by comp-<name>, claimed as backend/lambda/<dir>/**.
LAMBDA_EXISTING = """auth_refresh bedrock_agent_actions changelog_api coordination_monitor_api deploy_finalize
deploy_intake deploy_orchestrator doc_prep document_api feed_publisher feed_query github_integration
governance_audit graph_health_metrics graph_query_api graph_sync neo4j_backup project_service
reference_search checkout_service coordination_api tracker_mutation deploy_parity_validator code_read
rhythm_cycle appsync_feed_publisher convergence_telemetry opensearch_indexer""".split()
LAMBDA_NEW = """arc_walk_metrics auth_edge cost_digest deploy_capability_auditor env_drift_auditor
escalation_decision_authorizer glue_crawler_launcher governance_drift_check handoff_consolidation_engine
id_service json_to_parquet_transformer lifecycle_service mcp_signin memory_consolidation
opensearch_backfill percolation_monitor prod_health_monitor recompute_governance scoring_service
sns_anomaly_responder stale_checkout_monitor titan_embedding_backfill unlearning
user_preferences_api""".split()
CLOUDFORMATION = """01-data.yaml 02-compute.yaml 03-api-import-escalation-authorizer-p01.yaml 03-api.yaml
04-github-roles.yaml 05-monitoring.yaml 06-appsync-events.yaml 06-feature-flags.yaml 07-codedeploy.yaml
08-agent-auth.yaml 08-lambda-artifacts-staging.yaml 09-appconfig-governance.yaml 10-opensearch-node.yaml
11-appconfig-rhythm-tenants.yaml 12-mcp-signin.yaml 13-mcp-signin-client.yaml 14-mcp-edge-gamma.yaml
15-mcp-edge-prod.yaml resource-import-api-gamma-recover.json resource-import-api.json
resource-import-checkout-service-gamma-k45.json resource-import-compute-gamma-k44.json
resource-import-compute.json resource-import-data.json
resource-import-escalation-authorizer-gamma-p01.json resource-import-mcp-edge-gamma.json
resource-import-mcp-edge-prod.json resource-import-relationships-gamma-l13.json""".split()
ROOT_FILES = """.gitignore .trufflehog-exclude-paths.txt AGENTS.md CHANGELOG.md CLAUDE.md CONTRIBUTING.md
LICENSE NOTICE README.md VALIDATION_TEST.md""".split()


def census_claims():
    """component_id -> claim patterns in NX-2021-L/enceladus."""
    special = {"deploy_decide": "comp-devops-deploy-decide", "governance_mart": "comp-devops-governance-mart"}
    claims = {f"comp-{d.replace('_', '-')}": [f"backend/lambda/{d}/**"] for d in LAMBDA_EXISTING + LAMBDA_NEW}
    for directory, cid in special.items():
        claims[cid] = [f"backend/lambda/{directory}/**"]
    claims.update({
        "comp-graph-falkordb-plane": ["infrastructure/graph-plane/**"],
        "comp-enceladus-mcp-server": ["tools/enceladus-mcp-server/**"] + [
            f"backend/lambda/{d}/**" for d in ("mcp_code", "mcp_streamable", "mcp_streaming_gateway")],
        "comp-enceladus-docs": ["docs/**", "backend/*"] + ROOT_FILES,
        "comp-github-workflows": [".github/**"],
        "comp-enceladus-pwa": ["frontend/**", "infrastructure/cloudformation/07-ui-cdn.yaml"],
        "comp-cloudformation": [f"infrastructure/cloudformation/{f}" for f in CLOUDFORMATION]
        + ["infrastructure/cloudformation/isolation/**"],
        "comp-corpus-entropy": ["backend/lambda/corpus_entropy_engine/**",
                                "backend/lambda/corpus_entropy_gdmp_remediation/**"],
        "comp-enceladus-shared-layer": ["backend/lambda/shared_layer/**"],
        "comp-write-bench": ["tools/write-bench/**", "backend/lambda/write_bench_client/**"],
        "comp-enceladus-elr": ["tools/elr/**"],
        "comp-enceladus-tooling": ["tools/*", "tests/**", ".githooks/**", ".cursor/**"] + [
            f"tools/{d}/**" for d in ("cfn-guard", "cost_resource_guard_fixtures", "deploy-capability",
                                      "iam-audit", "isolation", "neo4j-migrations", "skills")],
        "comp-enceladus-infra-config": ["infrastructure/*", "envs/**", "infra/**"] + [
            f"infrastructure/{d}/**" for d in ("cloudfront", "external", "iam", "lambda-manifests",
                                               "opensearch", "parity", "s3-lifecycle", "scripts", "superset")],
        "comp-enceladus-contracts": ["contracts/**"],
    })
    return claims


def tracked_files():
    try:
        out = subprocess.run(
            ["git", "-C", HERE, "ls-tree", "-r", "-z", "--full-tree", "--name-only", BASE_COMMIT],
            capture_output=True, check=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return [p for p in out.stdout.decode("utf-8").split("\0") if p]


class CensusManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = tracked_files()
        if cls.files is None:
            raise unittest.SkipTest(f"commit {BASE_COMMIT} is not available to local git")
        cls.rows = []
        for cid, patterns in sorted(census_claims().items()):
            extra = {}
            if cid == "comp-enceladus-docs":
                # The live row: legacy no_code with no component_class, so class "code".
                extra = {"required_transition_type": "no_code", "component_class": ""}
            cls.rows.append(row(cid, sorted(c(p) for p in patterns), **extra))

    def test_every_file_has_exactly_one_owner(self):
        parsed = [(co.parse_claim(raw), r["component_id"]) for r in self.rows for raw in r["ownership_claims"]]
        owners = {p: [cid for claim, cid in parsed if co.claim_matches(claim, p)] for p in self.files}
        self.assertEqual([p for p, found in owners.items() if not found], [], "files with no owner")
        self.assertEqual({p: f for p, f in owners.items() if len(f) > 1}, {}, "files with two owners")
        built = manifest(self.rows)
        self.assertEqual(
            [o["component_id"] for o in co.owners_of(built, self.files)], [owners[p][0] for p in self.files])

    def test_the_validator_accepts_it_as_one_repository_manifest(self):
        problems, warnings = co.validate_rows(
            self.rows, [], [manifest([])], [], REPOS, {R: self.files})
        self.assertEqual(problems, [])
        self.assertEqual(warnings, [])
        self.assertLessEqual(len(self.rows), co.MAX_COMPONENT_CHANGES)


if __name__ == "__main__":
    unittest.main()
