import json
import copy
import itertools


class JSONFuzzer:
    
	def __init__(self, example_input):
		try:
				self.decoded_json = json.loads(example_input)
		except json.JSONDecodeError as e:
				print(f"Error: JSon not parseable: {e}")
				self.decoded_json = {}

	def _is_json(data):
		try:
			json.loads(data.strip())
			return True
		except (json.JSONDecodeError, ValueError):
			return False
    
	def generate_inputs(self):
		yield from self._basic_stress_tests()
		
		yield from self._string_tests()
		
		yield from self._number_tests()
		
		yield from self._invalid_json_tests()

    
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
		# yield 'A' * 100000
		# yield 'A' * 1000000
		
		# Big json file
		large_obj = {"big-data": "A" * 10000}
		yield json.dumps(large_obj)
		
		# Stack overflow
		for depth in [100, 500, 1000, 5000]:
				nested = self._generate_nested_json(depth)
				yield json.dumps(nested)
    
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
		
		vuln_strings = [
				'%s',
				'%x',
				'%n',
				'%s%s%s%s%s%s%s%s%s%s',
				'%x%x%x%x%x%x%x%x%x%x',
				'%n%n%n%n%n%n%n%n%n%n',
				'%s' * 100,
				'%x' * 100,
				
				'A' * 256,
				'A' * 512,
				'A' * 1024,
				'A' * 4096,
				'A' * 8192,
				'A' * 65536,
		]
		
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
		
		attack_numbers = [
				# Boundary values
				0,
				-1,
				1,
				
				# 32-bit
				(2 ** 31) - 1,      
				(2 ** 31),      
				-(2 ** 31),     
				-(2 ** 31) - 1,     
				(2 ** 32) - 1,    
				(2 ** 32),      
				
				# 64-bit
				(2 ** 63) - 1,
				(2 ** 63),
				
				(2 ** 8) - 1,            
				(2 ** 8),            
				(2 ** 16) - 1,            
				(2 ** 16),             
				
				999999999,
				9999999999,
				99999999999999999,
		]
		
		for key_list, val in self._traverse_json(self.decoded_json):
				if isinstance(val, (int, float)):
						for attack_number in attack_numbers:
								mutated = copy.deepcopy(self.decoded_json)
								self._rearrange_json_values_order(mutated, key_list, attack_number)
								yield json.dumps(mutated)
    
	def _invalid_json_tests(self):
			yield '{"ctf": "67"'
			yield '{"ctf": ["67"}'
			yield '["item"'
			
			yield '{"ctf": "67"}}'
			yield '["item"]]'
			
			yield '{"ctf": "67",}'
			yield '["item",]'
			
			yield '{ctf: "67"}'
			yield '{ctf: 67}'
			
			yield "{'ctf': '67'}"
			
			yield '{"number": NaN}'
			yield '{"number": Infinity}'
			yield '{"number": -Infinity}'
			
			yield '{"ctf": 67}'
			
			yield '{"ctf": "67'
			yield '{"ctf": "67\\"}'
			
			yield '{'
			yield '}'
			yield '['
			yield ']'
			yield '{]'
			yield '[}'

