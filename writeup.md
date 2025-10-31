Midpoint Checkin
The current fuzzer accounts for the first JSON binary and the first CSV binary.

The fuzzer generates inputs by calling upon fuzzer code in a different python file. It attempts to determine the content type of the example input and identifies if it is valid JSON input. If it is, the fuzzer generates inputs for the binary and attempts to parse them into the binary. The fuzzer captures the exit code of the binary and writes to a text file made specifically for that binary, should a crash or invalid program state be identified. This is determined by the value of the exit code captured. 
The JSON fuzzer section generates inputs from a series of tests.
The basic stress test involves providing empty input, whitespace, a buffer overflow attempt, an extremely large JSON file and a stack overflow.
The stack overflow is created by generating deeply nested JSON objects of varying sizes.

The string test involves providing a series of possibly vulnerable strings that may be misinterpreted by the binary. (These include format strings and extremely large strings for buffer overflows). 
The number tests involve sending a series of possible vulnerable numbers. (Boundary values, max and min 32 and 64 bit values)
Both the string and number tests sequentially identify points within the JSON which share the same data type. Those points are replaced by each vulnerable number or string and the new input is then returned. Additionally, they build on one another, such that the final JSON for both tests will have all of its strings / numbers replaced with vulnerable input. 

The invalid JSON test involves providing invalid JSON strings as input. (missing closing brackets, invalid brackets, etc.

The CSV fuzzer generates inputs from a series of tests.
The basic stress test involves providing empty input, whitespace, buffer overflow attempt, many csv columns, many csv rows, a big single field and many rows and columns together.

The delimiter test involves providing a series of interesting characters. (includes incorrect parsing of CSV data)

The quote test involves providing poorly quoted, nested, or incomplete data as input. 

The field tests involve providing edge cases to the binary. (mixed line breaks, signed zero edgecases, etc.)
