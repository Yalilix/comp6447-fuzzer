import json
import copy
import itertools

from fuzzers.fuzzer_utils import (
    ensure_text,
    has_binary_bytes,
    LONG_ASCII_STRINGS,
    EXTREME_NUMERIC_VALUES,
    FORMAT_ATTACKS,
)


class JSONFuzzer:
    
    def __init__(self, example_input):
        try:
                self.decoded_json = json.loads(example_input)
        except json.JSONDecodeError as e:
                print(f"Error: JSon not parseable: {e}")
                self.decoded_json = {}

    @staticmethod
    def _is_json(data):
        text = ensure_text(data)
        if not text:
            return False

        if has_binary_bytes(text):
            return False

        stripped = text.lstrip()
        if not stripped:
            return False

        if stripped[0] not in '{[':
            return False

        try:
            json.loads(stripped)
            return True
        except (json.JSONDecodeError, ValueError):
            return False
    
    def generate_inputs(self):
        yield from self._basic_stress_tests()
        yield from self._contiguous_payload_tests()
        yield from self._nested_structure_test()
        yield from self._string_tests()
        yield from self._number_tests()

    
    def _basic_stress_tests(self):
        # Empty input
        yield ''
        
        # Just whitespace
        yield '   '
        yield '\n\n\n'
        yield '\t\t\t'
        
        for length in [1000, 10000, 100000, 1000000]:
            yield 'A' * length

        for length in [10000, 200000]:
            yield json.dumps({"data": 'A' * length})
        
        # Stack overflow
        for depth in [100, 500, 1000, 5000]:
                nested = self._generate_nested_json(depth)
                yield json.dumps(nested)

    def _contiguous_payload_tests(self):
        base_template_prefix = '{"data":"'
        base_template_suffix = '"}'
        max_buffer = 0x270e
        max_payload = max_buffer - len(base_template_prefix) - len(base_template_suffix)
        lengths = [512, 2048, 4096, 8000, max_payload - 4, max_payload]
        for length in lengths:
            if length <= 0:
                continue
            if length > max_payload:
                length = max_payload
            payload = base_template_prefix + ('A' * length) + base_template_suffix
            yield payload

        array_lengths = [128, 512, 2048]
        for count in array_lengths:
            item = '"A"'
            repeat = min(count, 2000)
            payload = '[' + ','.join([item] * repeat) + ']'
            if len(payload) < max_buffer:
                yield payload

    def _nested_structure_test(self):
        for depth in [32, 64, 128, 256]:
            node = {"comp-root": "6447"}
            for _ in range(depth):
                node = {"comp-nested": [node, {"padding": "A" * 64}, {"padding": "B" * 64}, {"padding": "C" * 64}]}
            yield json.dumps(node)

        for width in [256, 512, 1024]:
            row = {"item": "A" * 128, "flag": True}
            grid = [row for _ in range(width)]
            yield json.dumps({"array": grid})
    
    def _generate_nested_json(self, depth):
        result = {"ctf": "67"}
        for i in range(depth):
                result = {"ctf-nested": result}
                return result
    
    def _traverse_json(self, obj, path=None):
        if path is None:
                path = []
        
        if isinstance(obj, dict):
                for key, value in obj.items():
                        current_path = path + [key]
                        yield (current_path, value)
                        if isinstance(value, (dict, list)):
                                yield from self._traverse_json(value, current_path)
        elif isinstance(obj, list):
                for i, value in enumerate(obj):
                        current_path = path + [i]
                        yield (current_path, value)
                        if isinstance(value, (dict, list)):
                                yield from self._traverse_json(value, current_path)
    
    def _rearrange_json_values_order(self, obj, key_list, vuln_value):
        current = obj
        for key in key_list[:-1]:
                current = current[key]
        current[key_list[-1]] = vuln_value
    
    def _string_tests(self):
        if not isinstance(self.decoded_json, dict):
                return
        
        vuln_strings = list(FORMAT_ATTACKS) + LONG_ASCII_STRINGS
        
        for key, val in self._traverse_json(self.decoded_json):
                if isinstance(val, str):
                        for attack_string in vuln_strings:
                                mutated = copy.deepcopy(self.decoded_json)
                                self._set_key(mutated, key, attack_string)
                                yield json.dumps(mutated)

    def _set_key(self, obj, path, value):
        current = obj
        for key in path[:-1]:
                current = current[key]
        current[path[-1]] = value
    
    def _number_tests(self):
        if not isinstance(self.decoded_json, dict):
                return
        
        for key_list, val in self._traverse_json(self.decoded_json):
                if isinstance(val, (int, float)):
                        for attack_number in EXTREME_NUMERIC_VALUES:
                                mutated = copy.deepcopy(self.decoded_json)
                                self._rearrange_json_values_order(mutated, key_list, attack_number)
                                yield json.dumps(mutated)
    

