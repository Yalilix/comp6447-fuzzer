import csv
from io import StringIO
import random

class CsvFuzzer:
    def __init__(self, sample_input):
        self.rows = None
        if CsvFuzzer.is_csv(sample_input):
            text = sample_input.decode()

            # Use sniffer on a sample
            dialect = csv.Sniffer().sniff(text)
            reader = csv.reader(StringIO(text), dialect)

            self.rows = list(reader)

    def is_csv(sample_input):
        try:
            text = sample_input.decode()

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

    def remove_row(self):
        copied_rows = [row[:] for row in self.rows]
        row_index = random.randint(0, len(copied_rows) - 1)
        copied_rows.pop(row_index)  # Remove the row
        return copied_rows

    def remove_column(self):
        copied_rows = [row[:] for row in self.rows]
        row = copied_rows[random.randint(0, len(copied_rows) - 1)]
        if len(row) > 0:
            random_col_idx = random.randint(0, len(row) - 1)
            row.pop(random_col_idx)  # Remove the column
        return copied_rows

    def generate(self):
        yield ""

        yield "A" * 100

        if self.rows != None:
            output = StringIO()
            writer = csv.writer(output)
            writer.writerows(self.rows[1:])  # Skip header
            yield output.getvalue()

        if self.rows != None:
            output = StringIO()
            writer = csv.writer(output)
            writer.writerows(self.remove_column())
            yield output.getvalue()

        if self.rows != None:
            output = StringIO()
            writer = csv.writer(output)
            writer.writerows(self.remove_row())
            yield output.getvalue()