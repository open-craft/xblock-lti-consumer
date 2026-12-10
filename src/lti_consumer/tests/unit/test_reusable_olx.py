"""
J8: authored reusable selections and overrides survive OLX export/import.
"""
from itertools import product
from unittest.mock import patch

import ddt
from django.test import SimpleTestCase
from lxml import etree
from xblock.fields import Scope, ScopeIds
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

    def test_blank_selection_after_reading_default_remains_explicit(self):
        """Opening a never-configured field before saving blank must not erase intent."""
        block = self.parse({})
        self.assertEqual(block.reusable_configuration_id, "")
        block.reusable_configuration_id = ""
        block.save()
        self.assertEqual(self.export(block).get("reusable_configuration_id"), "")

    @ddt.data(REFERENCE, "malformed-reference")
    def test_import_preserves_unresolved_reference_and_input_xml(self, reference):
        """Transport does not resolve, clear or rewrite an unavailable selection."""
        node = etree.Element("lti_consumer", reusable_configuration_id=reference)
        original = etree.tostring(node)
        destination = self.parse({})
        block = LtiConsumerXBlock.parse_xml(node, destination.runtime, destination.scope_ids)
        self.assertEqual(block.reusable_configuration_id, reference)
        self.assertEqual(etree.tostring(node), original)
        self.assertEqual(self.export(block).get("reusable_configuration_id"), reference)

    @ddt.data("saved-tool-public-key", None)
    def test_settings_fields_and_reference_only_export(self, public_key):
        """Transport uses content fields and cannot look up registration credentials."""
        block = self.parse({"reusable_configuration_id": REFERENCE})
        block.lti_1p3_passport_id = LEGACY_REFERENCE if public_key else None
        block.lti_1p3_tool_public_key = public_key
        self.assertEqual(block.fields["reusable_configuration_id"].scope, Scope.settings)
        self.assertEqual(block.fields["placement_overrides"].scope, Scope.settings)
        exported = self.export(block)
        self.assertEqual(exported.get("reusable_configuration_id"), REFERENCE)
        self.assertNotIn("lti_1p3_passport_id", exported.attrib)
        self.assertNotIn("lti_1p3_tool_public_key", exported.attrib)
        serialized = etree.tostring(exported).decode()
        self.assertNotIn("saved-tool-public-key", serialized)
        self.assertNotIn("lti_1p3_passport_id", serialized)
        self.assertNotIn("lti_1p3_tool_public_key", serialized)

    def test_a_stored_legacy_reference_exports_as_the_reference(self):
        """A block storing only the legacy UUID exports it as the canonical reference."""
        block = self.parse({})
        block.lti_1p3_passport_id = LEGACY_REFERENCE
        block.save()
        self.assertFalse(block.fields["reusable_configuration_id"].is_set_on(block))

        exported = self.export(block)

        self.assertEqual(exported.get("reusable_configuration_id"), LEGACY_REFERENCE)
        self.assertNotIn("lti_1p3_passport_id", exported.attrib)
        # Exporting reads stored content and never rewrites it.
        self.assertEqual(block.lti_1p3_passport_id, LEGACY_REFERENCE)
        self.assertEqual(block.reusable_configuration_id, "")
        self.assertFalse(block.fields["reusable_configuration_id"].is_set_on(block))

        imported = self.parse(dict(exported.attrib))
        self.assertEqual(imported.reusable_configuration_id, LEGACY_REFERENCE)
        self.assertFalse(imported.lti_1p3_passport_id)

    def test_a_stored_explicit_blank_reference_wins_over_the_legacy_reference(self):
        """An explicit canonical blank exports as blank, so the legacy UUID never returns."""
        block = self.parse({})
        block.lti_1p3_passport_id = LEGACY_REFERENCE
        block.reusable_configuration_id = ""
        block.save()

        exported = self.export(block)

        self.assertEqual(exported.get("reusable_configuration_id"), "")
        self.assertNotIn("lti_1p3_passport_id", exported.attrib)
        self.assertEqual(self.parse(dict(exported.attrib)).reusable_configuration_id, "")
        self.assertFalse(self.parse(dict(exported.attrib)).lti_1p3_passport_id)

    @ddt.data(None, {"button_text": None}, {1: "value"}, [])
    def test_invalid_overrides_rejected(self, overrides):
        """None is not inheritance; override maps require string keys."""
        block = self.parse({})
        with self.assertRaises((TypeError, ValueError)):
            block.placement_overrides = overrides

    @ddt.data(
        {"weight": "heavy"},
        {"has_score": "yes"},
        {"inline_height": 1.5},
        {"display_name": 3},
        {"custom_parameters": ["not-a-parameter"]},
        {"launch_target": "popup"},
    )
    def test_override_values_must_match_their_field_declaration(self, overrides):
        """An allowlisted override must have the type, and declared value, of its block field."""
        block = self.parse({})
        with self.assertRaises(ValueError):
            block.placement_overrides = overrides

    @ddt.data(-1, -0.5, float("inf"), float("nan"))
    def test_a_weight_override_must_be_finite_and_non_negative(self, weight):
        """The authored weight honours the field's declared minimum and finiteness."""
        block = self.parse({})
        with self.assertRaises(ValueError):
            block.placement_overrides = {"weight": weight}

        self.assertEqual(
            LtiConsumerXBlock.placement_overrides.from_json({"weight": weight, "display_name": "Kept"}),
            {"display_name": "Kept"},
        )

    @ddt.data(0, 0.0, 2, 2.5)
    def test_zero_and_positive_weights_are_valid_overrides(self, weight):
        """Zero and positive weights stay valid authored overrides."""
        block = self.parse({})
        block.placement_overrides = {"weight": weight}
        self.assertEqual(block.placement_overrides, {"weight": weight})

    def test_a_stored_override_map_drops_unusable_entries(self):
        """
        A map stored before validation existed is filtered on read, never raised on.

        The unusable entry falls back to inheritance; the usable ones stay exactly stored.
        """
        field = LtiConsumerXBlock.placement_overrides

        self.assertEqual(
            field.from_json({
                "weight": "heavy",
                7: "not-a-string-key",
                "custom_parameters": ["not-a-parameter"],
                "launch_target": "popup",
                "display_name": "Kept",
                "has_score": False,
            }),
            {"display_name": "Kept", "has_score": False},
        )

    @ddt.data(None, [], "not-a-map", 3)
    def test_a_stored_value_that_is_not_a_map_reads_as_empty(self, stored):
        """A stored non-map cannot break a launch: it reads as no overrides at all."""
        field = LtiConsumerXBlock.placement_overrides
        self.assertEqual(field.from_json(stored), {})

    @ddt.data("null", '{"button_text": null}', '["not-a-map"]', '{"launch_target": "popup"}', '{"weight": -1}')
    def test_invalid_overrides_rejected_on_import(self, serialized):
        """OLX cannot introduce null inheritance markers."""
        with self.assertRaises((TypeError, ValueError)):
            self.parse({"placement_overrides": serialized})

    def test_mutated_override_map_is_validated_before_save_and_export(self):
        """Mutable Dict fields must not bypass validation through in-place edits."""
        block = self.parse({})
        block.placement_overrides["button_text"] = None
        with self.assertRaises((TypeError, ValueError)):
            block.save()
        with self.assertRaises((TypeError, ValueError)):
            self.export(block)

    @ddt.data({}, {"button_text": "", "has_score": False, "weight": 0, "custom_parameters": []},
              {"launch_target": "modal"})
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

    def test_export_writes_the_authored_grading_fields(self):
        """Export reads content, never the placement resolution, so nothing is materialised."""
        block = self.parse({"reusable_configuration_id": REFERENCE})
        block.has_score = True
        block.weight = 7.5
        block.save()

        with patch.object(
            LtiConsumerXBlock,
            "_get_grading_settings",
            side_effect=AssertionError("export resolved a grading setting"),
        ):
            exported = self.export(block)

        self.assertIs(block.fields["has_score"].from_string(exported.get("has_score")), True)
        self.assertEqual(block.fields["weight"].from_string(exported.get("weight")), 7.5)

    def test_authored_grading_fields_round_trip_without_resolving(self):
        """Import and export keep the authored grading values, including explicit falsy ones."""
        imported = self.parse({
            "reusable_configuration_id": REFERENCE,
            "has_score": "False",
            "weight": "3",
        })
        self.assertIs(imported.fields["has_score"].read_from(imported), False)
        self.assertEqual(imported.fields["weight"].read_from(imported), 3.0)

        exported = self.export(imported)

        self.assertIs(imported.fields["has_score"].from_string(exported.get("has_score")), False)
        self.assertEqual(imported.fields["weight"].from_string(exported.get("weight")), 3.0)
