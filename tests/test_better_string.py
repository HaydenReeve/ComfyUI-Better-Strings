import importlib.util
import sys
import unittest
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]


def import_as_comfyui_does():
    """Import the cloned folder as a package from its path. The folder is not on ComfyUI's own import path."""
    sys.path[:] = [entry for entry in sys.path if Path(entry).resolve() != REPOSITORY]
    spec = importlib.util.spec_from_file_location("better_strings", REPOSITORY / "__init__.py")
    package = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = package
    spec.loader.exec_module(package)
    return package


class BetterMultilineString(unittest.TestCase):
    def setUp(self):
        self.package = import_as_comfyui_does()

    def output(self, **inputs):
        """Run the node as ComfyUI does, and return what its first output socket carries."""
        node = self.package.NODE_CLASS_MAPPINGS["BetterString"]
        return getattr(node(), node.FUNCTION)(**inputs)[0]

    def test_comfyui_offers_a_text_box_with_an_optional_chain_and_a_string_output(self):
        # Saved workflows find the node by "BetterString", and people find it by its display name and category.
        self.assertIn("BetterString", self.package.NODE_CLASS_MAPPINGS)
        node = self.package.NODE_CLASS_MAPPINGS["BetterString"]
        shown_name = self.package.NODE_DISPLAY_NAME_MAPPINGS.get("BetterString")
        self.assertEqual(("Better Things 💡", "Better Multiline String 💡"), (node.CATEGORY, shown_name))

        inputs = node.INPUT_TYPES()
        self.assertEqual(["string"], list(inputs["required"]), "the node should run with only its own text")
        text_type, text_options = inputs["required"]["string"]
        text_box = (text_type, text_options.get("multiline"))
        self.assertEqual(("STRING", True), text_box, "the string input should be a multiline text box")

        self.assertIn("chain", inputs["optional"])
        chain_type, chain_options = inputs["optional"]["chain"]
        socket = (chain_type, chain_options.get("forceInput"))
        self.assertEqual(("STRING", True), socket, "the chain input should be a socket for text")
        self.assertEqual("STRING", node.RETURN_TYPES[0], "the output should link to any text input")

    def test_text_with_nothing_chained_comes_out_unchanged(self):
        text = "galaxy inside, \n"
        for chained in ({}, {"chain": ""}, {"chain": " \n"}):
            with self.subTest(chained=chained):
                self.assertEqual(text, self.output(string=text, **chained))

    def test_chained_text_comes_first_then_one_comma_and_a_blank_line(self):
        for chain in ("glass bottle", "glass bottle,", "glass bottle, \n"):
            with self.subTest(chain=chain):
                self.assertEqual("glass bottle,\n\ngalaxy inside", self.output(chain=chain, string="galaxy inside"))

    def test_three_chained_nodes_keep_their_order(self):
        first = self.output(string="glass bottle")
        second = self.output(chain=first, string="galaxy inside")
        third = self.output(chain=second, string="on a shelf")
        self.assertEqual("glass bottle,\n\ngalaxy inside,\n\non a shelf", third)
