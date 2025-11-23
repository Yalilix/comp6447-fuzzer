# Final Documentation

# Overview

The harness (`fuzzer.py`) reads the sample input that comes with each binary, figures out what format it is (JSON, CSV, plaintext, XML, ELF) and spins up the right fuzzer. I'm using `pwntools.process()` to run everything to get the exit codes. The fuzzer generates inputs by calling upon fuzzer code in a different python file. It attempts to determine the content type of the example input and identifies if it is valid JSON input. If it is, the fuzzer generates inputs for the binary and attempts to parse them into the binary. The fuzzer captures the exit code of the binary and writes to a text file made specifically for that binary, should a crash or invalid program state be identified. This is determined by the value of the exit code captured.

We dedupe crashes. The first time we see a unique `(binary, crash_type, signal)` combination, it is saved to `fuzzer_output/bad_<binary>.txt`. After that, the same crashes/hangs get skipped. Hangs are caught with a timeout (default 5 seconds). I hash the first 128 bytes of stuff that hangs, and after seeing the same hash three times I print "infinite loop detected", which helps tell the difference between actual hangs and just slow programs.

# How the harness works

1. Format detection - each fuzzer has a `_is_<format>()` check so we only mutate valid inputs, the 7 formats specified.
2. Process stuff - spawn the binary, send it mutated data, close stdin and wait for the timeout. If it won't die, kill it and mark it as hung
3. Crash sorting - negative exit codes = signals, like segfault, abort, etc... If the the crashes already exist in our crashed_entry_map, meaning this payload was already used to fuzz the binary, then we skip it as we want to log only unique crashes. Other identical crashes will clutter the logs making it confusing and ineffective for vulnerability detection in the long run.
4. Filtering aborts - if a binary catches bad input and calls `abort()` due to some weird state that it encountered, it would continue to just keep fuzzing instead of writing a crash file.

- TODO add more...

# JSON fuzzer

- Detection - tries `json.loads()` to check if it's valid JSON. Anything with binary junk, markup tags, or weird prefixes gets rejected
- Basic stress testing - throws empty strings, whitespace spam, massive ASCII blobs, and super deeply nested objects (depth 100-5000) to break recursion limits
- Filling buffers - makes compact strings like `{"data":"AAAA..."}` and huge arrays (`["A","A",…]`) that nearly fill the read buffer, so any `memcpy`/`strcpy` hits the edge
- Nested spam - creates wide grid-like structures like `{"array": [{"item": "A"*128, "flag": true} × 1024]}` to mess with allocators and loops
- String/number testing - walks through the parsed JSON and swaps strings with format-string stuff (`%x`, `%n`, `%s%s`), numbers get replaced with possible vulnerable boundary values (0, -1, `INT32_MIN/MAX`, `INT64_MIN/MAX`, `2^63`, `1e308`). Each change is separate so I can tell which field broke it in the bad_output files.

What it catches - recursion stack overflows, unbounded string copies, integer overflow during parsing, type confusion in mixed objects

improvement - right now it doesn't preserve exact key layouts (like `{"0":0,"1":1}`) to bypass certain checks like in `json2`. We could've hardcoded an implementation for structure-preserving, but that wouldn't be a great fuzzer.

# CSV fuzzer

- Detection - uses Python's CSV parser to make sure rows/columns are consistent and there are actual delimiters
- Basic tests - empty inputs, whitespace floods, delimiter spam, unbalanced quotes, fields with null bytes or massive quoted strings
- Header/column mutations - removes or dupes headers, adds/removes columns per row, changes column counts to break state machines expecting fixed schemas
- Overflow tests - `_header_and_fixed_data_preserving_overflow_tests()` keeps the header and first few rows normal, then blows up a target column with huge payloads (`"AAAA…"`, `C␀D`, `A,,A` patterns). The mutated row gets repeated (1, 10, ... 100000 times) to blow past buffer limits

What it catches - column overflows, quote parsing bugs, delimiter handling issues, integer overflows in row/column counters

# Plaintext fuzzer

- Detection - accepts stuff with spaces/newlines/separators, rejects markup and JSON, makes sure text is mostly printable
- What it does:
  - Basic stress: repeats the seed, makes lines of different lengths (100-10000 chars), duplicates interesting tokens
  - Number replacement: swaps numeric lines with boundary values from `EXTREME_NUMERIC_VALUES`
  - Format string injection: sticks `%x`, `%p`, `%n` payloads around the original text
  - Magic numbers: inserts sequences like `\x00`, `\xff`, `\x00\xff`
  - Header/tail corruption: grabs the first few bytes and end of the sample, mixes them with a bunch of prefix combos, and makes variants with extra padding or newlines. Really useful for binaries that check a small header (like "JPG") then process the rest

What it catches - format string exploits, integer overflows in calculations, buffer overflows when copying long lines

# XML fuzzer

- parses with `xml.etree.ElementTree`, walks every element/attribute, and mutates both structure and content (deep nesting, wide trees, attribute spam, CDATA floods, entity expansion, format strings, null bytes). Keeps the XML valid while stressing parser recursion and attribute handling

# ELF fuzzer

- if the sample starts with `\x7FELF`, I mutate/corrupt header fields like `e_phoff`, `e_shoff`, entry sizes and counts, and make huge payloads to stress loaders that assume small section tables

# Coverage and Executed binary information

The fuzzer (fuzzer.py) uses a binary for instrumentation of each binary executed during fuzzing. 
This binary uses the linux library ptrace in order to perform singlestep and syscall execution on the binaries.
A multitude of #defines are used to set the maximum number of RIP addresses recorded, syscall count, instruction count, and input size from the fuzzer. A syscall and instruction count is established to ensure the binary is not trapped within an infinite loop.
Only one additional function is present within the C file, along with the main function. This function is used to append RIP addresses into the recorded blocks of RIP addresses. Each time a new RIP address is found (or an existing one with a different syscall), the RIP address is appended. A count is also used to determine the number of unique (RIP) addresses spotted by the program.

The main function takes in the fuzz input through fgets. Arguments were considered (argv), however this method was more compatible with the pre-existing methods of calling the fuzzers (p = process... p.send(data)). The syscall and instruction count are also recorded, along with the stop status and unique address count. These values are parsed to the python program through stdout (printf). This method avoids the creation of new files.
The unistd library is then utilised to construct a parent and child - used for recording the execution of instructions. In this instance, the parent process is used to examine the child process (the binary to fuzz), and allows for the fuzzer to begin tracing and observing the binaries to be fuzzed. 
The instrumentation consists of a while loop that captures the current registers and program status. Depending on the program status, the loop will exit, providing a status code relating to the programs status. The program does not execute if the status is determined to be equal to 5 (Status 5, or SIGTRAP is a breakpoint signal part of ptrace. This is automatically pushed in, and needs to be ignored to continue stepping through the entire program). The syscall values are grabbed, and the program will either trace a SINGLESTEP or a SYSCALL, depending on if the syscall was a SYS_write. The current RIP and rax are captured within the RIP blocks. 
If the instruction count or syscall count exceed their specified maximum, the program will kill itself, indicating an infinite loop, and providing an appropriate status. This loop continues until program finishes execution.
Once the program has finished execution, all of the useful information compiled by the C program is exported through stdout.
All of this information is captured by the python fuzzer by using p.recvuntil and p.recvline.

In terms of design decisions, due to a lack of understanding regarding the display of statistics and data collection, all of the data is available and stored within the python file and easily accessible, however is not displayed due to speed purposes. Additionally, the RIP addresses recorded and their associated syscalls can also be obtained within the python file.

Mutation is dependant on the returned status code obtained. Previously, without instrumentation, the exit code of the program could be obtained through pwntools and tracking the programs exit status. With the instrumenter, however, tracking of the exit code is much more finicky and annoying.

The data is collected in the python file and placed into a list. Inputs are fuzzed again if they are determined to have reached new coverage (more syscalls, different status or exit code or more instructions executed). These inputs ignore the usual setup for fuzzing and instead are automatically considered valid inputs and ran within their respective fuzzer files (b"A" * 1000 caused new instructions to execute, it is then considered our "existing input" and run within plaintext fuzzer file)
