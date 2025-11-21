#!/usr/bin/env python3
import os
import sys
from pwn import *
import json

from fuzzers.json_fuzzer import JSONFuzzer
from fuzzers.csv_fuzzer import CSVFuzzer
from fuzzers.plaintext_fuzzer import PlaintextFuzzer
from fuzzers.xml_fuzzer import XMLFuzzer
from fuzzers.elf_fuzzer import ELFFuzzer

BINARIES_DIR = "/binaries"
EXAMPLE_INPUT_DIR = "/example_inputs"
OUTPUT_DIR = "/fuzzer_output"

context.log_level = 'error'

TIMEOUT_SECONDS = int(os.environ.get("FUZZ_TIMEOUT_SECONDS", "5"))
crashed_entry_map = {}
timeout_map = {}

def check_crash_exist_already(progname, crash_type, signal_num):
    signature = (progname, crash_type, signal_num)
    if signature in crashed_entry_map:
        return False
    crashed_entry_map[signature] = True
    return True

def _is_likely_infinite_loop(progname, input_bytes):
    """Simple heuristic: repeated hangs on similar inputs indicate infinite loops."""
    head = input_bytes[:128]
    signature = (progname, hash(head))
    timeout_map[signature] = timeout_map.get(signature, 0) + 1
    return timeout_map[signature] > 2

def find_type_of_crash(exit_code):
    if exit_code is None:
        return ("Hang", None, None)
    if exit_code < 0:
        signal = -exit_code
        signal_names = {
            11: "Segmentation Fault",
            6: "Abort",
            8: "Floating Point Exception",
            4: "Illegal Instruction",
            7: "Bus Error",
        }
        crash_type = signal_names.get(signal, f"Signal {signal}")
        return (crash_type, signal, exit_code)
    return ("Normal Exit", None, exit_code)

def try_send(binary_path, input_data):
    try:
            p = process(binary_path)
            
            # Check if process is still alive before sending
            if p.poll(block=False) is not None:
                    # Process already exited
                    exit_code = p.poll(block=False)
                    p.close()
                    return exit_code
            
            # Try to send data
            try:
                    p.send(input_data)
                    p.proc.stdin.close()
            except (EOFError, BrokenPipeError):
                    # Process died while we were sending
                    exit_code = p.poll(block=False)
                    if exit_code is None:
                            # Still running somehow, wait for it
                            try:
                                    p.wait_for_close(timeout=TIMEOUT_SECONDS)
                                    exit_code = p.poll(block=False)
                            except Timeout:
                                    p.kill()
                                    return None
                    p.close()
                    return exit_code
            
            # Wait for process to finish with timeout
            try:
                    p.wait_for_close(timeout=TIMEOUT_SECONDS)
                    exit_code = p.poll(block=False)
            except Timeout:
                    # Process hung/timed out
                    print(f"Binary hung, killing it")
                    p.kill()
                    return None  # Indicates hang
            
            p.close()
            return exit_code
            
    except Exception as e:
            # Catch any other unexpected errors
            print(f"Unexpected error in try_send: {e}")
            try:
                    p.kill()
                    p.close()
            except:
                    pass
            return -1  # Return error code
            
def get_fuzzer(example_input):
    try:
        if example_input is None or len(example_input) == 0:
            return None
            
        if isinstance(example_input, bytes):
            sample_bytes = example_input
            sample_text = example_input.decode('utf-8', errors='ignore')
        else:
            sample_text = example_input
            sample_bytes = example_input.encode('utf-8', errors='ignore')

        if ELFFuzzer._is_elf(sample_bytes):
            return ELFFuzzer(sample_bytes)

        if JSONFuzzer._is_json(sample_text):
            return JSONFuzzer(sample_text)
        
        if CSVFuzzer._is_csv(sample_text):
            return CSVFuzzer(sample_text)

        if XMLFuzzer._is_xml(sample_text):
            return XMLFuzzer(sample_text)

        if PlaintextFuzzer._is_plaintext(sample_text):
            return PlaintextFuzzer(sample_text)

        return None
        
    except Exception as e:
        # Silently return None if detection fails
        return None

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
        fuzzer = get_fuzzer(example_input)
        # print(type(fuzzer))
        # print((fuzzer))
        if fuzzer is None:
            print(f"Error: Could not determine fuzzer type for {progname}")
            return

    except Exception as e:
            # print(f"Error: {e}")
            pass
    else:
            for input_data in fuzzer.generate_inputs():
                    if isinstance(input_data, bytes):
                        input_bytes = input_data
                    else:
                        input_bytes = input_data.encode()
                    # print(f"Testing {input_bytes} for {progname}")
                    exit_code = try_send(binary_path, input_bytes)
                    crash_type, signal_num, _ = find_type_of_crash(exit_code)

                    bad_output_path = os.path.join(OUTPUT_DIR, f"bad_{progname}.txt")
                    if exit_code == None:
                            if not check_crash_exist_already(progname, crash_type, signal_num):
                                    continue
                            infinite_loop = _is_likely_infinite_loop(progname, input_bytes)
                            loop_msg = "possible infinite loop" if infinite_loop else crash_type
                            print(f"{progname} is hanging (detected as: {loop_msg})")
                            with open(bad_output_path, "wb") as output_file:
                                    output_file.write(input_bytes)
                            return
                    elif exit_code < 0:
                            if crash_type == "Abort":
                                    continue
                            if not check_crash_exist_already(progname, crash_type, signal_num):
                                    continue
                            signal_info = f" (signal {signal_num})" if signal_num else ""
                            print(f"{progname} crashed with {crash_type}{signal_info}. Writing to {bad_output_path}")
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