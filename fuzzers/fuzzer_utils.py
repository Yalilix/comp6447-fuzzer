import string


PRINTABLE_WHITESPACE = set('\t\r\n ')


def ensure_text(data):
	if data is None:
		return ''
	if isinstance(data, str):
		return data
	try:
		return data.decode('utf-8')
	except Exception:
		return ''


def has_binary_bytes(text):
	return any(ord(ch) < 0x09 and ch not in '\n\r\t' for ch in text)


def looks_like_markup(text):
	trimmed = text.lstrip()
	if trimmed.startswith('<'):
		return True
	return trimmed.count('<') > trimmed.count(',') + trimmed.count(';')


def token_count_consistent(rows):
	if not rows:
		return False
	expected = len(rows[0])
	if expected == 0:
		return False
	for row in rows[1:]:
		if len(row) != expected:
			return False
	return True


COMMON_STRESS_STRINGS = [
	'',
	'   ',
	'\n\n\n',
	'\t\t\t',
	'A' * 1000,
	'A' * 10000,
]


FORMAT_ATTACKS = [
	'%s',
	'%x',
	'%n',
	'%s' * 10,
	'%x' * 10,
	'%n' * 10,
]

