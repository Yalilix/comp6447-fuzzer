# Start from a default ubuntu image.
FROM --platform=linux/amd64 ubuntu:22.04

RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install pwntools

# Copy/Compile my fuzzer
COPY csv_fuzzer.py /csv_fuzzer.py
COPY fuzzer.py /fuzzer.py
RUN chmod +x /fuzzer.py

# Run it.
# -u for unbuffered prints
CMD ["python3", "-u", "/fuzzer.py"]

