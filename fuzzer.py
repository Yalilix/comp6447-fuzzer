#!/usr/bin/env python3
import os
import sys
from pwn import *

BINARIES_DIR = "/binaries"
EXAMPLE_INPUT_DIR = "/example_inputs"
OUTPUT_DIR = "/fuzzer_output"

context.log_level = 'error'

def main():
    print("My python Fuzzer")

    binaries = [f for f in os.listdir(BINARIES_DIR) if os.path.isfile(os.path.join(BINARIES_DIR, f))]
    for binary in binaries:
        binary_path = os.path.join(BINARIES_DIR, binary)
        example_input_path = os.path.join(EXAMPLE_INPUT_DIR, f"{binary}.txt")
        bad_output_path = os.path.join(OUTPUT_DIR, f"bad_{binary}.txt")

        try:
            with open(example_input_path, "rb") as input_file:
                example_input = input_file.read()
                p = process(binary_path)
                p.sendline(example_input)

                exit_code = p.poll(block=True)
                if exit_code < 0:  # Negative return = signal/crash
                    print("Error: Example input crashed binary??")
                    sys.exit(1)
                p.close()

        except FileNotFoundError:
            print("Error: Example input file not found")
            sys.exit(1)
        except Exception as e:
            print(f"Error reading example input: {e}")
            sys.exit(1)

        p = process(binary_path)
        input = b"AAAAAAAAAAAAAAAAAAAAA"
        p.sendline(input)

        exit_code = p.poll(block=True)
        if exit_code == 0:
            print("Error: Couldn't crash binary??")
            sys.exit(1)

        p.close()

        print(f"I found a hack!. Writing to {bad_output_path}")
        with open(bad_output_path, "wb") as output_file:
            output_file.write(input)


if __name__ == "__main__":
    main()