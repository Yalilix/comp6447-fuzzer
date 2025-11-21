import json
import copy
import itertools
import csv

from fuzzers.fuzzer_utils import (
	ensure_text,
	has_binary_bytes,
	looks_like_markup,
	token_count_consistent,
)

def detect_header(rows):
    if len(rows) < 2:
        return False
    
    first_row = rows[0]
    second_row = rows[1]
    
    try:
        for val in second_row:
            float(val)
        for val in first_row:
            float(val)
        return False
    except ValueError:
        return True
    

class CSVFuzzer:
    
	def __init__(self, example_input):
		try:
				csv_lines = example_input.split('\n')
				self.csv_reader = csv.reader(csv_lines)
				self.csv_list = list(self.csv_reader)
		except csv.Error as e:
				print(f"Error: CSV not parseable: {e}")
				self.csv_list = []

		if not self.csv_list:
			self.csv_header = None
			self.csv_data = []
			return
		
		has_header = detect_header(self.csv_list)
		
		if has_header:
			self.csv_header = self.csv_list[0]
			self.csv_data = self.csv_list[1:]
		else:
			self.csv_header = None
			self.csv_data = self.csv_list

	@staticmethod
	def _is_csv(data):
		text = ensure_text(data)
		if not text:
			return False

		if has_binary_bytes(text):
			return False

		stripped = text.strip()
		if not stripped:
			return False

		if looks_like_markup(stripped):
			return False

		has_delimiter = any(delim in stripped for delim in [',', ';', '\t'])
		if not has_delimiter:
			return False

		try:
			rows = []
			for idx, row in enumerate(csv.reader(stripped.splitlines())):
				if not row:
					continue
				rows.append(row)
				if idx >= 67: 
					break
		except csv.Error:
			return False

		if not token_count_consistent(rows):
			return False

		column_count = len(rows[0])
		has_multiple_columns = column_count > 1
		has_multiple_rows = len(rows) > 1

		# Accept only if we actually observed more than one column, or delimiter-driven rows
		return has_multiple_columns or (has_multiple_rows and has_delimiter)

	def generate_inputs(self):
		yield from self._basic_stress_tests()
		yield from self._delimiter_tests()
		yield from self._quote_tests()
		yield from self._field_tests()
		yield from self._header_mutation_tests()
		yield from self._column_mutation_tests()
		yield from self._header_and_fixed_data_preserving_overflow_tests()
    
	def _basic_stress_tests(self):
		yield ''
		yield '\n'
		yield ' ' * 4096
		yield '67' * 8192
		yield ','.join(['A' * 512] * 256) + '\n'
		yield ('A' * 1024 + '\n') * 256

	def _delimiter_tests(self):
		yield (','.join(['A' * 128] * 64) + '\n') * 10
		yield (';' * 2048) + '\n'
		yield ('67,' * 1024) + '\n'
		yield '\t'.join(['A' * 256] * 32) + '\n'
	
	def _quote_tests(self):
		yield '"' + ('A' * 4000) + '"\n'
		yield '"A' * 1024
		yield ('"A"*' * 256) + '\n'
		yield '"A' + ('\x00' * 64) + 'A"\n'
		yield '"A' + ('"A' * 512)

	def _field_tests(self):
		yield ','.join(['0', '1', str(2**63 - 1), str(2**63 - 1)]) + '\n'
		yield ','.join(['-1', '-2147483649', '9999999999', '1e308']) + '\n'
		yield ('L,\x00') * 1024 + '\n'
		yield ('A' * 1024) + ',' + ('A' * 1024) + '\n'
		long_field = '"' + ('A' * 2048) + '"'
		yield ','.join([long_field] * 8) + '\n'
		
	def _header_mutation_tests(self):
		if not self.csv_data:
			return

		# Remove header
		if self.csv_header:
			yield '\n'.join([','.join(row) for row in self.csv_data])

		# Duplicate header
		if self.csv_header:
			duplicated = [self.csv_header, self.csv_header] + self.csv_data
			yield '\n'.join([','.join(row) for row in duplicated])

		# Header with different column count
		if self.csv_header:
			modified_header = self.csv_header + self.csv_header
			duplicated = [modified_header] + self.csv_data
			yield '\n'.join([','.join(row) for row in duplicated])

	def _column_mutation_tests(self):
		if not self.csv_data:
			return
		
		# Add extra column to random rows
		for i in range(min(5, len(self.csv_data))):
			mutated = copy.deepcopy(self.csv_data)
			mutated[i] = mutated[i] + ['EXTRA']
			rows = [self.csv_header] + mutated if self.csv_header else mutated
			yield '\n'.join([','.join(row) for row in rows])
		
		# Remove column from random rows
		for i in range(min(5, len(self.csv_data))):
			mutated = copy.deepcopy(self.csv_data)
			if len(mutated[i]) > 0:
				mutated[i] = mutated[i][:-1]
			rows = [self.csv_header] + mutated if self.csv_header else mutated
			yield '\n'.join([','.join(row) for row in rows])
		
		# Add column to all rows
		mutated = [row + ['EXTRA'] for row in self.csv_data]
		if self.csv_header:
			header_with_extra = self.csv_header + ['new_col']
			yield '\n'.join([','.join(header_with_extra)] + [','.join(row) for row in mutated])
		else:
			yield '\n'.join([','.join(row) for row in mutated])
		
		# Remove column from all rows
		mutated = [row[:-1] if len(row) > 0 else row for row in self.csv_data]
		if self.csv_header:
			header_removed = self.csv_header[:-1] if len(self.csv_header) > 0 else self.csv_header
			yield '\n'.join([','.join(header_removed)] + [','.join(row) for row in mutated])
		else:
			yield '\n'.join([','.join(row) for row in mutated])
		
		# Add multiple columns to random row
		if self.csv_data:
			mutated = copy.deepcopy(self.csv_data)
			mutated[0] = mutated[0] + ['A', 'B', 'C', 'D', 'E']
			rows = [self.csv_header] + mutated if self.csv_header else mutated
			yield '\n'.join([','.join(row) for row in rows])

	def _header_and_fixed_data_preserving_overflow_tests(self):
		if not self.csv_list:
			return

		first_row = self.csv_list[0]
		max_fields = max(len(row) for row in self.csv_list)
		if len(first_row) < max_fields:
			return

		# Keep the original header and the first few rows intact so parsers that
		# validate an expected layout of the data
		header_line = ','.join(first_row)
		data_rows = self.csv_list[1:] if len(self.csv_list) > 1 else []
		template_row = list(data_rows[0]) if data_rows else list(first_row)

		# We want to explode the target column, so make sure the row
		# has enough cells even if the input/template row was short.
		if len(template_row) < max_fields:
			template_row += ['A'] * (max_fields - len(template_row))

		target_column = min(max_fields - 1, len(template_row) - 1)
		base_rows = [','.join(row) for row in self.csv_list[1:max_fields]]

		lengths = [64, 128, 256, 512, 1028, 2048, 4096]
		payloads = []
		for length in lengths:
			payload = 'A' * length
			payloads.append(payload)
			payloads.append('"' + ('A' * (length - 2)) + '"')
			payloads.append('A' * (length // 2) + ',,A' * (length // 4))

		for payload in payloads:
			mutated = list(template_row)
			mutated[target_column] = payload
			row = ','.join(mutated)
			rows = [header_line]
			rows.extend(base_rows or ['6,7,6,9'])
			rows.append(row)

			# Repeat the overflowing row to push well past fixed-size buffers.
			for repeat in [1, 10, 100, 1000, 10000, 100000]:
				body = rows + [row] * repeat
				yield '\n'.join(body[:1000])