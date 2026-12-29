#!/usr/bin/env python3
"""
grammar_engine.py - Structured Grammar Fuzzing Engine
Generates and mutates syntax-conforming test cases for complex formats
(JSON, XML, SQL, TLV/Binary, and HTTP) to pass parser gates and reach core logic.
"""

import os
import sys
import json
import random
import struct
import argparse
from pathlib import Path

BOUNDARY_INTS = [
    0, 1, -1, 127, -128, 255, 256, 32767, -32768, 65535, 65536,
    2147483647, -2147483648, 4294967295, 4294967296,
    9223372036854775807, -9223372036854775808, 18446744073709551615
]

FORMAT_STRINGS = [
    "%s%s%s%s%s%s%s%s",
    "%x%x%x%x%x%x%x%x",
    "%n%n%n%n",
    "%99999999d",
    "%08x",
    "%p%p%p%p"
]

class GrammarJSON:
    """Grammar engine for JSON objects."""
    
    @staticmethod
    def generate_seed(index: int) -> bytes:
        mode = index % 6
        if mode == 0:
            # Boundary numbers & format strings
            obj = {
                "id": random.choice(BOUNDARY_INTS),
                "name": random.choice(FORMAT_STRINGS),
                "flags": [random.choice(BOUNDARY_INTS) for _ in range(4)],
                "active": True
            }
            return json.dumps(obj).encode("utf-8")
        elif mode == 1:
            # Deeply nested object
            depth = 30 + (index % 50)
            curr = {"payload": "A" * 64}
            for _ in range(depth):
                curr = {"child": curr}
            return json.dumps(curr).encode("utf-8")
        elif mode == 2:
            # Oversized string field
            obj = {
                "header": "TEST",
                "large_blob": "A" * 4096,
                "length": 4096
            }
            return json.dumps(obj).encode("utf-8")
        elif mode == 3:
            # Duplicate keys & Unicode edge cases
            raw = '{"key": 1, "key": "overwrite", "null_byte": "\\u0000", "surrogate": "\\ud800\\udc00"}'
            return raw.encode("utf-8")
        elif mode == 4:
            # Deeply nested array
            depth = 40 + (index % 40)
            curr = ["leaf"]
            for _ in range(depth):
                curr = [curr]
            return json.dumps(curr).encode("utf-8")
        else:
            # Mixed type juggling
            obj = {
                "str_as_num": "12345",
                "num_as_str": 54321,
                "bool_as_int": 1,
                "null_val": None,
                "empty_dict": {},
                "empty_list": []
            }
            return json.dumps(obj).encode("utf-8")

class GrammarXML:
    """Grammar engine for XML documents."""
    
    @staticmethod
    def generate_seed(index: int) -> bytes:
        mode = index % 5
        if mode == 0:
            # Entity expansion (Billion Laughs / quadratic pattern)
            xml = """<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ELEMENT lolz (#PCDATA)>
 <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
]>
<lolz>&lol2;</lolz>"""
            return xml.encode("utf-8")
        elif mode == 1:
            # Deeply nested tags
            depth = 30 + (index % 30)
            tags = [f"t{i}" for i in range(depth)]
            open_tags = "".join([f"<{t}>" for t in tags])
            close_tags = "".join([f"</{t}>" for t in reversed(tags)])
            return f"<?xml version=\"1.0\"?>{open_tags}payload{close_tags}".encode("utf-8")
        elif mode == 2:
            # CDATA with boundary format strings
            fmt = random.choice(FORMAT_STRINGS)
            xml = f"""<?xml version="1.0"?>
<root>
  <data><![CDATA[{fmt}]]]]><![CDATA[>]]></data>
</root>"""
            return xml.encode("utf-8")
        elif mode == 3:
            # Attribute overflow
            attrs = " ".join([f'attr_{i}="{random.choice(BOUNDARY_INTS)}"' for i in range(50)])
            xml = f'<?xml version="1.0"?><root {attrs}>content</root>'
            return xml.encode("utf-8")
        else:
            # Large text payload
            return f'<?xml version="1.0"?><node id="{index}">{"X" * 2048}</node>'.encode("utf-8")

class GrammarSQL:
    """Grammar engine for SQL statements."""
    
    @staticmethod
    def generate_seed(index: int) -> bytes:
        payloads = [
            b"SELECT * FROM users WHERE id = 1 UNION ALL SELECT 1, 'admin', '%s%s', 4;",
            b"SELECT id, data FROM records WHERE name = '' OR 1=1 -- -;",
            b"INSERT INTO logs (event) VALUES ('" + (b"A" * 2048) + b"');",
            b"UPDATE config SET val = 0x41414141 WHERE key = 'license';",
            b"SELECT 1; DROP TABLE temp_records; --",
            b"SELECT * FROM items WHERE price > " + str(random.choice(BOUNDARY_INTS)).encode("utf-8")
        ]
        return payloads[index % len(payloads)]

class GrammarTLV:
    """Grammar engine for binary Type-Length-Value protocols."""
    
    @staticmethod
    def generate_seed(index: int) -> bytes:
        magic_env = (os.environ.get("ARTEX_FUZZ_MAGIC") or "ARTX").encode("utf-8", errors="ignore")[:8]
        magic = magic_env or b"ARTX"
        mode = index % 4
        if mode == 0:
            # Length underflow (advertises large size with small payload -> OOB Read)
            opcode = 0x01
            adv_length = 0x7FFF
            actual_payload = b"OVERFLOW_TRIGGER"
            return magic + struct.pack(">HH", opcode, adv_length) + actual_payload
        elif mode == 1:
            # Length overflow (advertises small size with large payload -> Heap buffer overflow)
            opcode = 0x02
            adv_length = 4
            actual_payload = b"B" * 2048
            return magic + struct.pack(">HH", opcode, adv_length) + actual_payload
        elif mode == 2:
            # Multiple chained TLV chunks
            buf = bytearray(magic)
            for ch in range(5):
                pl = f"chunk_{ch}_{index}".encode("utf-8")
                buf.extend(struct.pack(">HH", 0x10 + ch, len(pl)))
                buf.extend(pl)
            return bytes(buf)
        else:
            # Extreme boundary opcode and zero length
            opcode = 0xFFFF
            adv_length = 0
            return magic + struct.pack(">HH", opcode, adv_length)

class GrammarHTTP:
    """Grammar engine for HTTP requests."""
    
    @staticmethod
    def generate_seed(index: int) -> bytes:
        host_hdr = (os.environ.get("ARTEX_FUZZ_TARGET_HOST") or "target.local").strip() or "target.local"
        mode = index % 4
        if mode == 0:
            # Chunked transfer encoding desync
            req = (
                "POST /api/v1/update HTTP/1.1\r\n"
                f"Host: {host_hdr}\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Content-Type: application/json\r\n\r\n"
                "4\r\n"
                "test\r\n"
                "0\r\n\r\n"
            )
            return req.encode("utf-8")
        elif mode == 1:
            # Header injection & boundary length
            req = (
                f"GET /resource?query={random.choice(FORMAT_STRINGS)} HTTP/1.1\r\n"
                f"Host: {host_hdr}\r\n"
                f"Content-Length: {random.choice(BOUNDARY_INTS)}\r\n"
                "X-Custom-Auth: Bearer secret_token\r\n\r\n"
            )
            return req.encode("utf-8")
        elif mode == 2:
            # Massive header overflow
            headers = "".join([f"X-Header-{i}: {'A' * 64}\r\n" for i in range(50)])
            req = f"GET / HTTP/1.1\r\nHost: {host_hdr}\r\n{headers}\r\n"
            return req.encode("utf-8")
        else:
            # Pipeline request
            req = (
                f"GET /first HTTP/1.1\r\nHost: {host_hdr}\r\n\r\n"
                f"GET /second HTTP/1.1\r\nHost: {host_hdr}\r\n\r\n"
            )
            return req.encode("utf-8")

def generate_corpus(grammar_type: str, count: int, out_dir: str) -> dict:
    """Generates count seeds of specified grammar in out_dir."""
    p = Path(out_dir).resolve()
    p.mkdir(parents=True, exist_ok=True)

    grammar_type = grammar_type.lower()
    engine_map = {
        "json": GrammarJSON,
        "xml": GrammarXML,
        "sql": GrammarSQL,
        "tlv": GrammarTLV,
        "binary": GrammarTLV,
        "http": GrammarHTTP
    }

    engine = engine_map.get(grammar_type)
    if not engine:
        return {"error": f"Unsupported grammar type '{grammar_type}'. Choose from: json, xml, sql, tlv, http"}

    ext_map = {
        "json": ".json",
        "xml": ".xml",
        "sql": ".sql",
        "tlv": ".bin",
        "binary": ".bin",
        "http": ".req"
    }
    ext = ext_map.get(grammar_type, ".raw")

    created = []
    for i in range(count):
        seed_data = engine.generate_seed(i)
        filename = f"seed_{grammar_type}_{i+1:03d}{ext}"
        filepath = p / filename
        with open(filepath, "wb") as f:
            f.write(seed_data)
        created.append(str(filepath))

    return {
        "status": "success",
        "grammar": grammar_type,
        "count": len(created),
        "out_dir": str(p),
        "files": created
    }

def main():
    parser = argparse.ArgumentParser(description="Structured Grammar Fuzzing Engine")
    parser.add_argument("--grammar", choices=["json", "xml", "sql", "tlv", "binary", "http"], required=True, help="Grammar type")
    parser.add_argument("--count", type=int, default=10, help="Number of seed cases to generate")
    parser.add_argument("--out-dir", default="./grammar_corpus", help="Output directory")

    args = parser.parse_args()
    res = generate_corpus(args.grammar, args.count, args.out_dir)
    print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()
