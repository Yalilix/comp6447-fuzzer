#!/usr/bin/env python3
import os
import sys
from pwn import *

from fuzzers.json_fuzzer import JSONFuzzer

BINARIES_DIR = "/binaries"
EXAMPLE_INPUT_DIR = "/example_inputs"
OUTPUT_DIR = "/fuzzer_output"

context.log_level = 'error'

def try_send(binary_path, input_data):
    p = process(binary_path)
    p.send(input_data)
    p.proc.stdin.close()
    # Wait for process to finish with timeout
    try:
        p.wait_for_close(timeout=5)
        exit_code = p.poll(block=False)
    except Timeout:
        # Process hung/timed out
        print(f"Binary hung, killing it")
        p.kill()
        return None  # Indicates hang
    p.close()

    return exit_code

def fuzz_binary(progname):
    print("###############################################################")
    print(f"Fuzzing {progname}")

    binary_path = os.path.join(BINARIES_DIR, progname)
    example_input_path = os.path.join(EXAMPLE_INPUT_DIR, f"{progname}.txt")

    # Try with sample input
    try:
        with open(example_input_path, "rb") as input_file:
            example_input = input_file.read()

            exit_code = try_send(binary_path, example_input)

            if exit_code == None or exit_code != 0:
                print(f"Error: Example input crashed binary {progname}??")
                sys.exit(1)
    except FileNotFoundError:
        print(f"Error: Example input file for {progname} not found")
        sys.exit(1)
    except Exception as e:
        print(f"Error reading example input: {e}")
        sys.exit(1)

    # Fuzz
    try:
        example_input_str = example_input.decode()
        json_fuzzer = JSONFuzzer(example_input_str)
    except Exception as e:
        # print(f"Error: {e}")
        pass
    else:
        for input_data in json_fuzzer.generate_inputs():
            input_bytes = input_data.encode()
            # print(f"Testing {input_bytes} for {progname}")
            exit_code = try_send(binary_path, input_bytes)

            bad_output_path = os.path.join(OUTPUT_DIR, f"bad_{progname}.txt")
            if exit_code == None:
                print(f"{progname} is hanging")
                with open(bad_output_path, "wb") as output_file:
                    output_file.write(input_bytes)
                return
            elif exit_code < 0:
                print(f"{progname} returned {exit_code}. Writing to {bad_output_path}")
                with open(bad_output_path, "wb") as output_file:
                    output_file.write(input_bytes)
                return
        print(f"No crash found for {progname}")


def main():
    binaries = [f for f in os.listdir(BINARIES_DIR) if os.path.isfile(os.path.join(BINARIES_DIR, f))]
    for binary in binaries:
        fuzz_binary(binary)


if __name__ == "__main__":
    main()