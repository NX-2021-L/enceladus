"""ENC-TSK-T77-0B: CloudFormation refuses a template key without a value ("'null' values are not allowed in templates").

Removing the last entry of a list leaves such a key behind; YAML accepts it, the change set does not.
"""
import pathlib
import unittest

import yaml

TEMPLATE = pathlib.Path(__file__).resolve().parents[1] / "infrastructure" / "cloudformation" / "02-compute.yaml"


class _Loader(yaml.SafeLoader):
    pass


def _tag(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return {suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {suffix: loader.construct_sequence(node, deep=True)}
    return {suffix: loader.construct_mapping(node, deep=True)}


_Loader.add_multi_constructor("!", _tag)


def null_paths(value, path=()):
    if value is None:
        return ["/".join(path)]
    if isinstance(value, dict):
        return [p for k, v in value.items() for p in null_paths(v, path + (str(k),))]
    if isinstance(value, list):
        return [p for i, v in enumerate(value) for p in null_paths(v, path + (str(i),))]
    return []


class NoNullValues(unittest.TestCase):
    def test_a_key_without_a_value_is_found(self):
        doc = yaml.load("Resources:\n  F:\n    Properties:\n      Layers:\n      Role: !GetAtt R.Arn\n", Loader=_Loader)
        self.assertEqual(null_paths(doc), ["Resources/F/Properties/Layers"])

    def test_compute_template_has_none(self):
        self.assertEqual(null_paths(yaml.load(TEMPLATE.read_text(), Loader=_Loader)), [])


if __name__ == "__main__":
    unittest.main()
