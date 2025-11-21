import struct


from fuzzers.fuzzer_utils import (
    FORMAT_ATTACKS,
)

class ELFFuzzer:
    ELF_MAGIC = b"\x7fELF"

    def __init__(self, example_input):
        example_bytes = ELFFuzzer._convert_to_bytes(example_input)
        self.data = example_bytes if example_bytes else self._default_elf64()

        # Many of the mutations expect at least a full ELF header
        if len(self.data) < 0x40:
            self.data = self.data.ljust(0x40, b"\x00")

    @staticmethod
    def _convert_to_bytes(data):
        if data is None:
            return b""
        if isinstance(data, bytes):
            return data
        return data.encode("utf-8", errors="ignore")

    def _default_elf64(self):
        buf = bytearray(0x40)
        buf[:4] = self.ELF_MAGIC
        buf[4] = 2  
        buf[5] = 1  
        buf[6] = 1  
        struct.pack_into("<H", buf, 0x10, 2) 
        struct.pack_into("<H", buf, 0x12, 0x3E)
        struct.pack_into("<I", buf, 0x14, 1)
        struct.pack_into("<Q", buf, 0x18, 0x400000)
        struct.pack_into("<Q", buf, 0x20, 0x40)
        struct.pack_into("<Q", buf, 0x28, 0x200)
        struct.pack_into("<H", buf, 0x34, 0x40)
        struct.pack_into("<H", buf, 0x36, 0x38)
        struct.pack_into("<H", buf, 0x38, 1)
        struct.pack_into("<H", buf, 0x3A, 0x40)
        struct.pack_into("<H", buf, 0x3C, 1)
        return bytes(buf)

    @staticmethod
    def _is_elf(data):
        sample = ELFFuzzer._convert_to_bytes(data)
        if len(sample) < 4:
            return False
        return sample.startswith(ELFFuzzer.ELF_MAGIC)

    def generate_inputs(self):
        yield from self._basic_tests()
        yield from self._mutate_sizes_tests()
        yield from self._overflow_offsets()
        yield from self._jumbo_payloads()
        yield from self._format_string_sections()

    def _basic_tests(self):
        yield self.data
        yield self.data[:0x40]
        yield self.data + b"\x00" * 128

    def _mutate_sizes_tests(self):
        # e_phnum - 0x38, e_shnum - 0x3C, e_shstrndx - 0x3E
        targets = [
            (0x38, 0xFFFF),
            (0x38, 0x7FFF),
            (0x3C, 0xFFFF),
            (0x3C, 0x2000),
            (0x3E, 0xFFFF),
        ]
        for offset, value in targets:
            yield self._patch_word(self.data, offset, value, size=2)
        
				# e_phentsize - 0x36, e_shentsize - 0x3A
        for offset in (0x36, 0x3A):
            for value in (0, 8, 0x80, 0x200, 0x3FFF):
                yield self._patch_word(self.data, offset, value, size=2)

    def _overflow_offsets(self):
        # e_phoff - 0x20, e_shoff - 0x28
        offsets = [0x20, 0x28]
        values = [0, 0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF, 0x1000000000000000]
        for off in offsets:
            for val in values:
                yield self._patch_word(self.data, off, val, size=8)

    def _jumbo_payloads(self):
        lengths = [0x100, 0x1000, 0x10000, 0x100000]
        for length in lengths:
            body = (b"A" * (length - 4)) if length > 4 else b"ADAM"
            yield self.ELF_MAGIC + body

        yield self.ELF_MAGIC + b"\x00" * 0x1000 + b"%s%s%s"

    def _format_string_sections(self):
        buf = bytearray(self.data)
        for attack in FORMAT_ATTACKS:
            mutated = bytearray(buf)
            inserted = attack[: min(len(attack), 10)]
            mutated[10: 10 + len(inserted)] = inserted
            yield bytes(mutated)

    # Helper to patch integer values into the ELF header
    def _patch_word(self, data, offset, value, size):
        pack_formats = {2: "<H", 4: "<I", 8: "<Q"}
        fmt = pack_formats[size]
        buf = bytearray(data)
        struct.pack_into(fmt, buf, offset, value & ((1 << (size * 8)) - 1))
        return bytes(buf)

