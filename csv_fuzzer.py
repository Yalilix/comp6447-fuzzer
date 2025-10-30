import csv
from io import StringIO

class CsvFuzzer:
    def __init__(self):
        pass

    def is_csv(sample_input):
        try:
            text = sample_input.decode()

            # dialect = csv.Sniffer().sniff(text)
            # reader = csv.reader(StringIO(text), dialect)

            # rows = list(reader)
            # # Check if it looks like a CSV
            # if len(rows) < 1:
            #     return False

            # col_counts = [len(row) for row in rows if row]
            # if not col_counts:
            #     return False

            # Use sniffer on a sample
            dialect = csv.Sniffer().sniff(text)
            reader = csv.reader(StringIO(text), dialect)

            rows = list(reader)
            # Must have at least 2 rows
            if len(rows) < 1:
                return False

            # Get non-empty rows
            non_empty_rows = [row for row in rows if row and any(cell.strip() for cell in row)]
            if len(non_empty_rows) < 2:
                return False

            # Check column consistency - at least 80% of rows should have the same column count
            col_counts = [len(row) for row in non_empty_rows]
            most_common_count = max(set(col_counts), key=col_counts.count)

            # Must have at least 2 columns
            if most_common_count < 2:
                return False

            consistent_rows = sum(1 for c in col_counts if c == most_common_count)
            if consistent_rows / len(col_counts) < 0.8:
                return False

            return True
        except Exception as e:
            return False

    def generate(self):
        yield ""

        yield "A" * 10000