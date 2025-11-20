import json
import string

from fuzzers.fuzzer_utils import (
    COMMON_STRESS_STRINGS,
    FORMAT_ATTACKS,
    ensure_text,
    looks_like_markup,
)


class PlaintextFuzzer:
    def __init__(self, example_input):
        self.data = ensure_text(example_input)
        self.lines = self.data.splitlines() if self.data else []

        if self.lines:
            longest = ''
            for line in self.lines:
                if len(line) > len(longest):
                    longest = line
            self.longest_line = longest
        else:
            self.longest_line = self.data or 'A'
        
        meaningful_parts = self.data.replace('\n', ' ').split(' ')
        self.meaning_data = [data for data in meaningful_parts if len(data) > 2]

    def _is_plaintext(data):
        text = ensure_text(data)
        if not text:
            return False

        trimmed = text.strip()
        if not trimmed:
            return False

        if looks_like_markup(trimmed):
            return False

        if trimmed and trimmed[0] in '{[':
            try:
                json.loads(trimmed)
                return False
            except (json.JSONDecodeError, ValueError):
                pass

        has_newline = '\n' in text
        has_space = ' ' in text
        has_separator = any(sep in text for sep in [':', ';', '-', '_', '.'])
        return has_newline or has_space or has_separator

    def generate_inputs(self):
        yield from self._baseline_tests()
        yield from self._line_length_tests()
        yield from self._make_longer_original_data()
        yield from self._format_string_tests()
        yield from self._duplicate_meaningful_data()
        yield from self._numeric_line_tests()
        yield from self._magic_number_tests()
        yield from self._corrupting_header_and_tail_tests()

    def _baseline_tests(self):
        for item in COMMON_STRESS_STRINGS:
            yield item
        if self.data:
            yield self.data
        yield '\n'.join(self.lines[:5]) if self.lines else self.data

    def _line_length_tests(self):
        base_line = self.longest_line or 'A'
        lengths = [100, 1000, 5000, 10000]
        for size in lengths:
            repeats = (size // max(1, len(base_line))) + 2
            payload = (base_line * repeats)[:size]
            yield payload
            yield payload + '\n' + base_line

    def _make_longer_original_data(self):
        if not self.data:
            return
        yield from ((self.data + '\n') * length for length in [2, 4, 10, 50, 100])

    def _format_string_tests(self):
        for attack in FORMAT_ATTACKS:
            yield attack
            yield f'{attack}\n{self.data}'
            yield f'{self.data}\n{attack}'

    def _duplicate_meaningful_data(self):
        # select the first 3 meaningful data and duplicate them
        if not self.meaning_data:
            return
        for data in self.meaning_data[:3]:
            for count in [10, 100, 1000]:
                yield ' '.join([data] * count)
                yield '\n'.join([data] * count)

    def _numeric_line_tests(self):
        if not self.lines:
            return
        boundaries = [
            '0', '1', '-1',
            '2147483647', '2147483648', '-2147483648', '-2147483649',
            '4294967295', '4294967296',
            '999999999', '99999999999',
        ]
        for idx, line in enumerate(self.lines):
            strip_line = line.strip()
            if not strip_line or not strip_line.lstrip('-').isdigit():
                continue
            for value in boundaries:
                mutated = list(self.lines)
                mutated[idx] = value
                yield '\n'.join(mutated)

    def _magic_number_tests(self):
        magic_numbers = [
            b'\x00',
            b'\xff',
            b'\x7f',
            b'\x00' * 8,
            b'\xff' * 8,
            b'\x00\xff' * 4,
        ]
        for magic_number in magic_numbers:
            try:
                payload = magic_number.decode('latin-1')
            except UnicodeDecodeError:
                continue
            yield payload
            yield payload * 10
            if self.data:
                yield payload + self.data
                yield self.data + payload

    def _corrupting_header_and_tail_tests(self):
        if not self.data:
            return

        base = self.data
        header_len = 3 if len(base) >= 5 else 0
        header = base[:header_len]
        tail = base[header_len:]

        if len(tail) < 2:
            return

        suffix = tail[2:]
        if not suffix:
            suffix = base[header_len + 2:]

        prefix_pairs = [
            (b'\x01', b'\x01'),
            (b'\x02', b'\x03'),
            (b'\x04', b'\x05'),
            (b'\x05', b'\x05'),
            (b'\x07', b'\x02'),
            (b'\x09', b'\x01'),
            (b'\x06', b'\x07'),
            (b'\x08', b'\x07'),
            (b'\x09', b'\x08'),
            (b'\x09', b'\x09'),
            (b'\x0b', b'\x09'),
        ]

        for byte_one, byte_two in prefix_pairs:
            new_header = (byte_one + byte_two).decode('latin-1', errors='ignore')
            mutated_tail = new_header + suffix
            payload = header + mutated_tail
            
            yield payload
            yield payload + ('A' * 50)
            yield payload + '\n'

