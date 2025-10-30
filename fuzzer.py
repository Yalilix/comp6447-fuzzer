#!/usr/bin/env python3
import os
import sys
from pwn import *

BINARIES_DIR = "/binaries"
EXAMPLE_INPUT_DIR = "/example_inputs"
OUTPUT_DIR = "/fuzzer_output"

context.log_level = 'error'

def fuzz_binary(progname):
    print(f"Trying to fuzz {progname}")

    binary_path = os.path.join(BINARIES_DIR, progname)
    example_input_path = os.path.join(EXAMPLE_INPUT_DIR, f"{progname}.txt")

    # Try with sample input
    try:
        with open(example_input_path, "rb") as input_file:
            example_input = input_file.read()
            p = process(binary_path)
            p.send(example_input)

            p.shutdown('send')
            try:
                p.wait_for_close(timeout=5)
                exit_code = p.poll(block=False)
            except Timeout:
                print(f"Binary hung, killing it")
                p.kill()
                return

            if exit_code != 0:
                print(f"Error: Example input crashed binary {progname}??")
                sys.exit(1)
            p.close()
    except FileNotFoundError:
        print(f"Error: Example input file for {progname} not found")
        sys.exit(1)
    except Exception as e:
        print(f"Error reading example input: {e}")
        sys.exit(1)

    # Fuzz
    p = process(binary_path)
    input = b"AAAAAAAAAAAAAAAAAAAAA"
    p.send(input)

    p.shutdown('send')
    # Wait for process to finish with timeout
    try:
        p.wait_for_close(timeout=5)
        exit_code = p.poll(block=False)
    except Timeout:
        # Process hung/timed out
        print(f"Binary hung, killing it")
        p.kill()
        return  # Indicates hang

    if exit_code != 0:
        bad_output_path = os.path.join(OUTPUT_DIR, f"bad_{progname}.txt")
        print(f"I found a hack!. Writing to {bad_output_path}")
        with open(bad_output_path, "wb") as output_file:
            output_file.write(input)
    else:
        print(f"No crash found for {progname}")
    p.close()


def main():
    binaries = [f for f in os.listdir(BINARIES_DIR) if os.path.isfile(os.path.join(BINARIES_DIR, f))]
    print(binaries)
    for binary in binaries:
        fuzz_binary(binary)


if __name__ == "__main__":
    main()