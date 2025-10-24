from pwn import process
import sys

binary = sys.argv[1]
example_file = sys.argv[2]

try:
    with open(example_file, "r") as f:
        example_input = f.read()
except FileNotFoundError:
    print("Error: Example input file not found")
    sys.exit(1)

p = process(binary)
p.sendline(example_input)
if p.poll(block=True) != 0:
    print("Error: Example input crashed binary")
    sys.exit(1)

input = example_input
for i in range(1000):
    input += 'A'

    p = process(binary)
    p.sendline(input)
    if p.poll(block=True) < 0:
        print("Error: Example input crashed binary")
        sys.exit(1)

    if p.poll(block=True) < 0:
        print("Found vulnerability in program, saving to file bad.txt")
        with open(f"fuzzer_output/bad_{binary}.txt", "w") as output:
            output.writelines([input])
        exit()

    p.close()

