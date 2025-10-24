# Start from a default ubuntu image.
FROM ubuntu:22.04

# Install Python (so Python scripts can run)
RUN apt-get update && apt-get install -y python3

# Copy your Python fuzzer into the container
COPY fuzzer.py /fuzzer.py

# Make it executable if you want to run it like ./fuzzer.py
RUN chmod +x /fuzzer.py

# Run the Python fuzzer
CMD ["python3", "/fuzzer.py"]
