"""
J8: authored reusable selections and overrides survive OLX export/import.
"""
from itertools import product
from unittest.mock import patch

import ddt
from django.test import SimpleTestCase
from lxml import etree
from xblock.fields import ScopeIds
from workbench.runtime import WorkbenchRuntime
from xblock.runtime import DictKeyValueStore

from lti_consumer.lti_xblock import LtiConsumerXBlock

REFERENCE = "e9feb139-4e4c-4fb1-96ee-e614f1e04356"
LEGACY_REFERENCE = "26f07117-c602-4ecf-a793-a203d01e51ed"


@ddt.ddt
class TestReusableOlx(SimpleTestCase):
    """Exercise the real XBlock XML parser and serializer, without SQL access."""

    def parse(self, attributes):
        """Import into fresh field storage, as a destination block would."""
        with patch("workbench.runtime.WORKBENCH_KVS", DictKeyValueStore()):
            runtime = WorkbenchRuntime()
        keys = ScopeIds(None, "lti_consumer", "definition", "usage")
        node = etree.Element("lti_consumer", attributes)
        return LtiConsumerXBlock.parse_xml(node, runtime, keys)

    def export(self, block):
        """Serialize through bytes so XML escaping and empty attributes are exercised."""
        node = etree.Element("lti_consumer")
        block.add_xml_to_node(node)
        return etree.fromstring(etree.tostring(node))

    @ddt.data(*product((None, "", REFERENCE), (None, "", LEGACY_REFERENCE)))
    @ddt.unpack
    def test_reference_precedence_round_trip(self, canonical, legacy):
        """Only an absent canonical attribute permits legacy import fallback."""
        attributes = {}
        if canonical is not None:
            attributes["reusable_configuration_id"] = canonical
        if legacy is not None:
            attributes["lti_1p3_passport_id"] = legacy
        expected = canonical if canonical is not None else legacy

        block = self.parse(attributes)
        self.assertEqual(block.reusable_configuration_id, expected or "")
        exported = self.export(block)
        self.assertEqual(exported.get("reusable_configuration_id"), expected)
        self.assertNotIn("lti_1p3_passport_id", exported.attrib)

        imported = self.parse(dict(exported.attrib))
        self.assertEqual(imported.reusable_configuration_id, expected or "")
        self.assertEqual(self.export(imported).get("reusable_configuration_id"), expected)

    @ddt.data(None, "", REFERENCE)
    def test_authored_reference_presence_round_trip(self, reference):
        """An explicit blank exports as an empty attribute, not an absent attribute."""
        block = self.parse({})
        if reference is not None:
            block.reusable_configuration_id = reference
        block.save()

        exported = self.export(block)
        self.assertEqual(exported.get("reusable_configuration_id"), reference)
        imported = self.parse(dict(exported.attrib))
        self.assertEqual(imported.reusable_configuration_id, reference or "")
        self.assertEqual(self.export(imported).get("reusable_configuration_id"), reference)

    @ddt.data({}, {"button_text": "", "has_score": False, "weight": 0, "custom_parameters": []})
    def test_override_dictionary_round_trip(self, overrides):
        """Key absence inherits; explicit falsy values keep their keys and types."""
        block = self.parse({"reusable_configuration_id": REFERENCE})
        block.placement_overrides = overrides
        block.save()

        exported = self.export(block)
        imported = self.parse(dict(exported.attrib))
        self.assertEqual(imported.placement_overrides, overrides)
        self.assertEqual(imported.reusable_configuration_id, REFERENCE)
        self.assertNotIn("lti_1p3_passport_id", exported.attrib)
