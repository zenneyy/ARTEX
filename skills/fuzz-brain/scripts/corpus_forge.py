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

DEFAULT_DICT_TOKENS = {
    "binary": [
        '"\\x00"', '"\\xff"', '"\\x7f"', '"\\x80"',
        '"\\xde\\xad\\xbe\\xef"', '"%s"', '"%n"', '"%x"',
    ],
    "json": [
        '"true"', '"false"', '"null"', '"[]"', '"{}"',
        '"admin"', '"token"', '"id"', '"\\u0000"', '"%s"',
    ],
    "http": [
        '"HTTP"', '"HTTP/1.1"', '"POST"', '"GET"', '"HEAD"', '"PUT"',
        '"Transfer-Encoding"', '"Content-Length"', '"Host"', '"Cookie"', '"Authorization"',
    ],
}


def _escape_dict_token(tok: str) -> str:
    s = str(tok)
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        inner = s[1:-1]
    else:
        inner = s
    # Preserve valid \xHH escapes while escaping stray backslashes and quotes
    escaped = []
    i = 0
    while i < len(inner):
        ch = inner[i]
        if ch == "\\" and i + 3 < len(inner) and inner[i + 1] == "x" and all(c in "0123456789abcdefABCDEF" for c in inner[i + 2:i + 4]):
            escaped.append(inner[i:i + 4])
            i += 4
            continue
        if ch == "\\":
            escaped.append("\\\\")
        elif ch == '"':
            escaped.append('\\"')
        elif ch == "\n":
            escaped.append("\\n")
        elif ch == "\r":
            escaped.append("\\r")
        else:
            escaped.append(ch)
        i += 1
    return f'"{"".join(escaped)}"'


def generate_dict(out_dir, tokens=None, proto_type="binary"):
    dict_file = os.path.join(out_dir, "tokens.dict")
    default_tokens = list(DEFAULT_DICT_TOKENS.get(proto_type, DEFAULT_DICT_TOKENS["binary"]))
    if tokens:
        for t in tokens:
            default_tokens.append(_escape_dict_token(t))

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
    dict_file = generate_dict(args.out_dir, tokens=args.tokens, proto_type=args.proto)

    result = {
        "status": "success",
        "corpus_count": len(seeds),
        "corpus_dir": os.path.abspath(os.path.join(args.out_dir, "corpus")),
        "dict_file": os.path.abspath(dict_file)
    }
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
