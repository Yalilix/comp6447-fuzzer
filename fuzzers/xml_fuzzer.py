import xml.etree.ElementTree as ET

from fuzzers.fuzzer_utils import (
    COMMON_STRESS_STRINGS,
    EXTREME_NUMERIC_VALUES,
    FORMAT_ATTACKS,
    LONG_ASCII_STRINGS,
    ensure_text,
    has_binary_bytes,
)


class XMLFuzzer:
    MAX_STRUCTURE_TARGETS = 24

    def __init__(self, example_input):
        self.data = ensure_text(example_input) or "<root></root>"
        self.root_tag = "root"
        self.known_tags = set()
        self.tree = None
        self._init_structure_state()

    def _init_structure_state(self):
        try:
            root = ET.fromstring(self.data)
            self.tree = root
            self.root_tag = root.tag or "root"
            self.known_tags = {elem.tag for elem in root.iter() if isinstance(elem.tag, str)}
        except ET.ParseError:
            self.tree = None
            self.known_tags = {"root", "item", "node"}

        if not self.known_tags:
            self.known_tags = {"root"}

    @staticmethod
    def _is_xml(data):
        text = ensure_text(data)
        if not text:
            return False

        trimmed = text.lstrip()
        if not trimmed.startswith("<"):
            return False

        if trimmed.startswith("{") or trimmed.startswith("["):
            return False

        if has_binary_bytes(text):
            return False

        if trimmed.count("<") < 2 or trimmed.count(">") < 2:
            return False

        try:
            ET.fromstring(text)
            return True
        except ET.ParseError:
            return False

    def generate_inputs(self):
        yield from self._baseline_tests()
        yield from self._structure_preserving_mutations_tests()
        yield from self._tag_depth_tests()
        yield from self._wide_tree_tests()
        yield from self._mutating_attributes_with_extreme_cases_tests()
        yield from self._format_string_tests()
        yield from self._null_byte_injection_tests()
    
    def _baseline_tests(self):
        for payload in COMMON_STRESS_STRINGS:
            yield wrap_with_root(payload, self.root_tag)

        yield self.data

    def _structure_preserving_mutations_tests(self):
        if self.tree is None:
            return

        element_paths = list(enumerate_paths(self.tree))
        for idx, (path, elem) in enumerate(element_paths):
            if idx >= self.MAX_STRUCTURE_TARGETS:
                break

            if elem.text and elem.text.strip():
                for payload in text_payloads():
                    cloned = clone_tree(self.tree)
                    if cloned is None:
                        continue
                    target = get_by_path(cloned, path)
                    target.text = payload
                    yield serialize_tree(cloned)

            if elem.attrib:
                for attr_name in list(elem.attrib.keys()):
                    for payload in attribute_payloads():
                        cloned = clone_tree(self.tree)
                        if cloned is None:
                            continue
                        target = get_by_path(cloned, path)
                        target.attrib[attr_name] = payload
                        yield serialize_tree(cloned)

    def _tag_depth_tests(self):
        tag = self.root_tag
        for depth in [8, 16, 32, 64, 128, 256, 512]:
            payload = "ADAM"
            for _ in range(depth):
                payload = f"<{tag}>{payload}</{tag}>"
            yield payload

    def _wide_tree_tests(self):
        child_tag = next(iter(self.known_tags), "item")
        child_template = f"<{child_tag} attr=\"ADAM\"/>"
        for width in [64, 128, 256, 512, 1024]:
            children = child_template * width
            yield wrap_with_root(children, self.root_tag)

    def _mutating_attributes_with_extreme_cases_tests(self):
        tag = next(iter(self.known_tags), "node")
        for value in LONG_ASCII_STRINGS:
            yield f"<{tag} attr=\"{value}\">{value}</{tag}>"

        for number in EXTREME_NUMERIC_VALUES:
            payload = str(number)
            yield f"<{tag} count=\"{payload}\" unit=\"{payload}\">{payload}</{tag}>"

    def _format_string_tests(self):
        tag = next(iter(self.known_tags), "value")
        for attack in FORMAT_ATTACKS:
            yield f"<{tag}>{attack}</{tag}>"
            yield f"<{tag} attr=\"{attack}\">text</{tag}>"

    def _null_byte_injection_tests(self):
        tag = next(iter(self.known_tags), "blob")
        payload = "A" * 64 + "\x00" + "B" * 64
        yield f"<{tag}>{payload}</{tag}>"
        yield f"<{tag} attr=\"{payload}\">Z</{tag}>"


''' XML Fuzzer Helpers Functions '''
def wrap_with_root(inner, root_tag):
    return f"<{root_tag}>{inner}</{root_tag}>"


def enumerate_paths(element, path=()):
    yield path, element
    for idx, child in enumerate(list(element)):
        yield from enumerate_paths(child, path + (idx,))


def clone_tree(tree):
    if tree is None:
        return None
    serialized = ET.tostring(tree, encoding="unicode")
    return ET.fromstring(serialized)


def get_by_path(root, path):
    node = root
    for idx in path:
        children = list(node)
        if idx >= len(children):
            return node
        node = children[idx]
    return node


def serialize_tree(root):
    return ET.tostring(root, encoding="unicode")


def attribute_payloads():
    for payload in LONG_ASCII_STRINGS[:5]:
        yield payload
    null_break = "A" * 64 + "\x00" + "B" * 64
    yield null_break
    for attack in FORMAT_ATTACKS:
        yield attack * 4
    for number in EXTREME_NUMERIC_VALUES[:8]:
        yield str(number)


def text_payloads():
    for payload in LONG_ASCII_STRINGS:
        yield payload
    for attack in FORMAT_ATTACKS:
        yield attack * 8
    yield "C" * 128 + "\x00" + "D" * 128

