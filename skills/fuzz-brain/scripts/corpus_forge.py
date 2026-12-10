#!/usr/bin/env python3
"""
corpus_forge.py - Semantic Seed & Protocol Dictionary Generator
Generates initial corpus seeds and AFL/libFuzzer token dictionaries.
"""

import sys
import os
import json
import argparse

DEFAULT_SEEDS = {
    "json": [
        b'{"id": 1, "name": "test"}',
        b'{"nested": {"array": [1, 2, 3], "flag": true}}',
        b'{"null_val": null, "unicode": "\\u0041\\u0042"}',
        b'[]',
        b'{}'
    ],
    "http": [
        b"GET / HTTP/1.1\r\nHost: target.local\r\n\r\n",
        b"POST /api/v1/resource HTTP/1.1\r\nHost: target.local\r\nContent-Length: 13\r\nContent-Type: application/json\r\n\r\n{\"key\":\"val\"}",
        b"HEAD /index.html HTTP/1.0\r\n\r\n"
    ],
    "binary": [
        b"\x00\x00\x00\x00",
        b"\xff\xff\xff\xff",
        b"\x7f\xff\xff\xff",
        b"\x80\x00\x00\x00",
        b"A" * 64,
        b"\xde\xad\xbe\xef"
    ]
}

def generate_corpus(out_dir, proto_type="binary", extra_seeds=None):
    corpus_dir = os.path.join(out_dir, "corpus")
    os.makedirs(corpus_dir, exist_ok=True)
    
    seeds = list(DEFAULT_SEEDS.get(proto_type, DEFAULT_SEEDS["binary"]))
    if extra_seeds:
        for s in extra_seeds:
            seeds.append(s.encode("utf-8") if isinstance(s, str) else s)

    created = []
    for i, seed in enumerate(seeds):
        fname = os.path.join(corpus_dir, f"seed_{i:04d}.bin")
        with open(fname, "wb") as f:
            f.write(seed)
        created.append(fname)
    return created

def generate_dict(out_dir, tokens=None):
    dict_file = os.path.join(out_dir, "tokens.dict")
    default_tokens = [
        '"\\x00"', '"\\xff"', '"\\x7f"', '"\\x80"',
        '"HTTP"', '"POST"', '"GET"', '"JSON"', '"admin"', '"token"',
        '"\\xde\\xad\\xbe\\xef"', '"%s"', '"%n"', '"%x"'
    ]
    if tokens:
        for t in tokens:
            quoted = f'"{t}"' if not (t.startswith('"') and t.endswith('"')) else t
            default_tokens.append(quoted)

    with open(dict_file, "w", encoding="utf-8") as f:
        for t in sorted(set(default_tokens)):
            f.write(f"{t}\n")
    return dict_file

def main():
    parser = argparse.ArgumentParser(description="Corpus & Token Dictionary Forge")
    parser.add_argument("--out-dir", default="./fuzz_workspace", help="Output directory")
    parser.add_argument("--proto", choices=["binary", "json", "http"], default="binary", help="Protocol profile")
    parser.add_argument("--tokens", nargs="+", default=[], help="Extra tokens for the dictionary")

    args = parser.parse_args()
    os.makedirs(args.out_dir, exist_ok=True)

    seeds = generate_corpus(args.out_dir, proto_type=args.proto)
    dict_file = generate_dict(args.out_dir, tokens=args.tokens)

    result = {
        "status": "success",
        "corpus_count": len(seeds),
        "corpus_dir": os.path.abspath(os.path.join(args.out_dir, "corpus")),
        "dict_file": os.path.abspath(dict_file)
    }
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
