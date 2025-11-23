import string
import struct

class JPEGFuzzer:
    
    JPEG_MAGIC = b"\xFF\xD8"
    JPEG_END = b"\xFF\xD9"
    
    def __init__(self, example_input):
        example_bytes = JPEGFuzzer._convert_to_bytes(example_input)
        self.data = example_bytes if example_bytes else self._default_jpeg()
        pass

    def _convert_to_bytes(data):
        if data is None:
            return b""
        if isinstance(data, bytes):
            return data
        return data.encode("utf-8", errors="ignore")
    
    def _default_jpeg(self):
        return bytes.fromhex(
            # SOI
            "FFD8"
            # APP0 JFIF
            "FFE000104A46494600010101006000600000"
            # DQT
            "FFDB004300"
            "01010101010101010101010101010101010101"
            "0101010101010101010101010101010101010101"
            "0101010101010101010101010101"
            # SOF0
            "FFC00011080001000103012200021101031101"
            # DHT
            "FFC4001F00000105010101010101000000000000"
            "000102030405060708090A0B"
            # SOS
            "FFDA000C03010002110311003F00"
            # Minimal compressed bitstream (1 pixel)
            "00"
            # EOI
            "FFD9"
        )      

    def _is_jpeg(data):
        sample = JPEGFuzzer._convert_to_bytes(data)
        if len(sample) < 4:
            return False
        return sample.startswith(JPEGFuzzer.JPEG_MAGIC) and sample.endswith(JPEGFuzzer.JPEG_END)

    def generate_inputs(self):
        yield from self._basic_tests()
        yield from self._mutate_markers()
        yield from self._mutate_dimensions()
        yield from self._mutate_dht()
        yield from self._mutate_dqt()
        yield from self._mutate_segment_lengths()
        yield from self._entropy_mutations()
        yield from self._jumbo_payloads()

    def _basic_tests(self):
        yield self.data
        yield self.data[:0x32]
        yield self.data + b"\x00" * 128
    def _mutate_markers(self):
        # Common JPEG markers
        markers = [b"\xFF\xD8", b"\xFF\xD9", b"\xFF\xDB", b"\xFF\xC0", b"\xFF\xC4", b"\xFF\xDA"]

        for m in markers:
            idx = self.data.find(m)
            if idx != -1:
                # corrupt the second byte
                corrupted = bytearray(self.data)
                corrupted[idx+1] ^= 0xFF
                yield bytes(corrupted)

                # zero it
                corrupted = bytearray(self.data)
                corrupted[idx+1] = 0x00
                yield bytes(corrupted)

    def _mutate_segment_lengths(self):
        

        i = 0
        data = self.data
        while i < len(data) - 4:
            if data[i] == 0xFF and data[i+1] not in (0xD8, 0xD9):  # skip SOI/EOI
                seg_len = struct.unpack(">H", data[i+2:i+4])[0]

                # corrupt length
                for new_len in (0, 1, 0xFFFF, seg_len // 2, seg_len * 2):
                    mutated = bytearray(data)
                    struct.pack_into(">H", mutated, i+2, new_len & 0xFFFF)
                    yield bytes(mutated)

                i += seg_len + 2
            else:
                i += 1

    def _mutate_dimensions(self):
        sof = self.data.find(b"\xFF\xC0")
        if sof != -1:
            # offset inside SOF0:
            # precision: 1 byte
            # height: 2 bytes
            # width:  2 bytes
            for offset in (sof+5, sof+7):
                for val in (0, 1, 255, 1024, 65535):
                    mutated = bytearray(self.data)
                    struct.pack_into(">H", mutated, offset, val & 0xFFFF)
                    yield bytes(mutated)

    def _mutate_dqt(self):
        idx = self.data.find(b"\xFF\xDB")
        if idx != -1:
            # overwrite quant table with junk
            for pattern in (b"\x00"*64, b"\xFF"*64, b"A"*64, bytes(range(64))):
                mutated = bytearray(self.data)
                start = idx + 5  # skip marker + length + table_id
                mutated[start:start+64] = pattern
                yield bytes(mutated)


    def _mutate_dht(self):
        idx = self.data.find(b"\xFF\xC4")
        if idx != -1:
            # scramble Huffman symbols
            mutated = bytearray(self.data)
            section_start = idx + 4
            section_end = section_start + 100
            for i in range(section_start, min(section_end, len(mutated))):
                mutated[i] ^= 0xFF
            yield bytes(mutated)

    def _entropy_mutations(self):
        sos = self.data.find(b"\xFF\xDA")
        if sos != -1:
            # corruption after SOS = chaos
            for amount in (16, 64, 256, 1024):
                mutated = bytearray(self.data)
                start = sos + 2
                for i in range(start, min(start+amount, len(mutated))):
                    mutated[i] ^= 0xAB
                yield bytes(mutated)

    def _jumbo_payloads(self):
        for size in (0x100, 0x1000, 0x10000):
            yield b"\xFF\xD8" + b"A" * size + b"\xFF\xD9"
