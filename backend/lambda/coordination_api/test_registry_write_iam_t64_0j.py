"""CoordinationApiRole allows exactly the registry write the handler makes (ENC-TSK-T64-0J).

The role had GetItem, Scan and Query on the projects table, so the registry seed and the PUT failed with
AccessDenied on dynamodb:UpdateItem. The grant is one statement, limited by dynamodb:Attributes to the attributes
_write_project_code_repos touches. These tests read the template and the handler, so the two cannot drift apart,
and they hold the role's aggregate inline-policy size under the 10,240 character cap on both planes.
"""

import json
import os
import re
import unittest

import yaml

HERE = os.path.dirname(__file__)
TEMPLATE = os.path.join(HERE, "..", "..", "..", "infrastructure", "cloudformation", "02-compute.yaml")
SOURCE = os.path.join(HERE, "lambda_function.py")
ACCOUNT, REGION = "123456789012", "us-west-2"
SIZE_CAP = 10240


class _Loader(yaml.SafeLoader):
    pass


def _tag(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)


_Loader.add_multi_constructor("!", _tag)


def _role_policies():
    with open(TEMPLATE, encoding="utf-8") as fh:
        doc = yaml.load(fh, Loader=_Loader)
    return doc["Resources"]["CoordinationApiRole"]["Properties"]["Policies"]


def _resolve(text: str, suffix: str) -> str:
    return (text.replace("${AWS::Region}", REGION).replace("${AWS::AccountId}", ACCOUNT)
            .replace("${EnvironmentSuffix}", suffix))


def _resolved_policies(suffix: str):
    return json.loads(_resolve(json.dumps(_role_policies()), suffix))


def _statement():
    found = [
        st
        for pol in _role_policies()
        for st in pol["PolicyDocument"]["Statement"]
        if st.get("Sid") == "ProjectsRegistryWrite"
    ]
    assert len(found) == 1, "expected exactly one ProjectsRegistryWrite statement"
    return found[0]


def _handler_write_call() -> str:
    with open(SOURCE, encoding="utf-8") as fh:
        text = fh.read()
    start = text.index("def _write_project_code_repos(")
    end = text.index("\ndef ", start + 10)
    return text[start:end]


def _handler_attributes() -> set:
    body = _handler_write_call()
    attrs = {"project_id"}  # the Key
    update = re.search(r'UpdateExpression="SET ([^"]+)"', body).group(1)
    attrs |= {part.split("=")[0].strip() for part in update.split(",")}
    for cond in re.findall(r'"(attribute_(?:not_)?exists\((\w+)\)[^"]*)"', body):
        attrs |= set(re.findall(r"attribute_(?:not_)?exists\((\w+)\)", cond[0]))
    return attrs


class RegistryWriteIamTests(unittest.TestCase):
    def test_statement_is_update_item_on_the_projects_table_only(self):
        st = _statement()
        self.assertEqual(st["Effect"], "Allow")
        self.assertEqual(st["Action"], "dynamodb:UpdateItem")
        self.assertTrue(st["Resource"].endswith(":table/projects${EnvironmentSuffix}"), st["Resource"])
        self.assertNotIn("/index/", st["Resource"])

    def test_condition_allows_every_attribute_the_handler_writes_or_names_and_nothing_else(self):
        st = _statement()
        allowed = set(st["Condition"]["ForAllValues:StringEquals"]["dynamodb:Attributes"])
        self.assertEqual(set(st["Condition"]), {"ForAllValues:StringEquals"})
        self.assertEqual(allowed, _handler_attributes())

    def test_the_write_asks_for_no_return_values(self):
        # dynamodb:Attributes also governs what a request returns: ALL_OLD or ALL_NEW would name every attribute.
        self.assertNotIn("ReturnValues", _handler_write_call())

    def test_handler_attributes_are_the_expected_four(self):
        self.assertEqual(_handler_attributes(),
                         {"project_id", "code_repos", "code_repos_updated_at", "code_repos_updated_by"})

    def test_no_other_update_item_grant_on_the_projects_table(self):
        for pol in _role_policies():
            for st in pol["PolicyDocument"]["Statement"]:
                if st.get("Sid") == "ProjectsRegistryWrite":
                    continue
                actions = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
                res = st["Resource"] if isinstance(st["Resource"], list) else [st["Resource"]]
                hits_projects = any(re.search(r":table/projects\$\{EnvironmentSuffix\}$", r) for r in res)
                if hits_projects:
                    self.assertNotIn("dynamodb:UpdateItem", actions)
                    self.assertNotIn("dynamodb:*", actions)

    def test_inline_policies_stay_under_the_size_cap_on_both_planes(self):
        for suffix in ("", "-gamma"):
            total = sum(
                len(re.sub(r"\s", "", json.dumps(p["PolicyDocument"], separators=(",", ":"))))
                for p in _resolved_policies(suffix)
            )
            self.assertLess(total, SIZE_CAP, f"suffix {suffix!r}: {total} characters")


if __name__ == "__main__":
    unittest.main()
