import json
import copy
import itertools
import csv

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

	def _is_csv(data):
		try:
			stripped = data.strip()
			if not stripped:
					return False
			
			if ',' not in stripped and '\n' not in stripped:
					return False
			
			csv_lines = stripped.split('\n')
			csv_reader = csv.reader(csv_lines)
			rows = list(csv_reader)
			
			return len(rows) > 0
			
		except (csv.Error, Exception):
				return False

	def generate_inputs(self):
		yield from self._basic_stress_tests()

		yield from self._delimiter_tests()

		yield from self._quote_tests()

		yield from self._field_tests()

		yield from self._sample_mutation_tests()

		yield from self._column_mutation_tests()
    
	def _basic_stress_tests(self):
		# Empty input
		yield ''
		
		# Just whitespace
		yield '   '
		yield '\n\n\n'
		yield '\t\t\t'
		
		# BOF attempt
		yield 'A' * 1000
		yield 'A' * 10000
		
		# Many columns 
		yield ','.join(['col'] * 1000)
		yield ','.join(['A'] * 10000)

		# Many rows
		yield '\n'.join(['a,b,c'] * 1000)
		
		# Big single field
		yield f'"{("A" * 10000)}"'

		# Many rows and columns
		yield ','.join([f'"{("X" * 1000)}"' for _ in range(100)])

	def _delimiter_tests(self):
		yield 'abc'
		yield 'a b c'
		
		yield ',,,,'
		yield 'a,,,,,b'
		
		yield 'a,b,c\nd;e;f'
		yield 'a\tb\tc'
		
		yield 'a,b,c,'
		yield 'a,b,c,\nd,e,f,'
	

	def _quote_tests(self):
		yield '"incomplete'
		yield 'a,"b,c'
		yield '"a"b"'
		
		yield '"a""b"'
		yield '"""'
		yield '"""""'
		
		yield 'a"b"c'
		yield 'a,"b"c"'
		
		yield '"""nested"""'
		
		yield '"line1\nline2"'
		yield '"a,b\nc,d"'

	def _field_tests(self):
		yield 'a,b,c\nd,e'  
		yield 'a,b\nc,d,e'
		yield 'a,b,c\n\nd,e,f'
		
		yield 'a,\x00,c'  
		yield 'a,\r\n,c'
		yield 'a,b\rc\nd,e,f'
		
		yield '1e308,1e309'
		yield '-0,+0'
		yield 'NaN,Infinity,-Infinity'

	def _sample_mutation_tests(self):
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

		# Different delimiter
		duplicated = [self.csv_header] + self.csv_data
		yield '\n'.join(['|'.join(row) for row in self.csv_data])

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