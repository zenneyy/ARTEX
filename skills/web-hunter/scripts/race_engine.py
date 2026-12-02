#!/usr/bin/env python3
# skills/web-hunter/scripts/race_engine.py
# Microsecond-Synchronized Concurrency & Single-Packet Race Testing Engine
# Targets: Time-of-Check to Time-of-Use (TOCTOU), Limit Overruns, Double-Spend,
# One-Time Token Exhaustion, and State Machine Desynchronization.

import argparse
import collections
import hashlib
import json
import os
import socket
import ssl
import sys
import threading
import time
from urllib.parse import urlparse

def parse_http_response(raw_data: bytes) -> dict:
    """Parse raw HTTP response bytes into status code, headers, and body."""
    try:
        header_end = raw_data.find(b"\r\n\r\n")
        if header_end == -1:
            header_end = raw_data.find(b"\n\n")
            sep_len = 2
        else:
            sep_len = 4

        if header_end == -1:
            return {"status_code": 0, "headers": {}, "body": raw_data.decode("utf-8", errors="replace")}

        header_bytes = raw_data[:header_end]
        body_bytes = raw_data[header_end + sep_len:]

        lines = header_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
        status_line = lines[0].split()
        status_code = int(status_line[1]) if len(status_line) > 1 and status_line[1].isdigit() else 0

        headers = {}
        for l in lines[1:]:
            if ":" in l:
                k, v = l.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        return {
            "status_code": status_code,
            "headers": headers,
            "body": body_bytes.decode("utf-8", errors="replace"),
            "content_length": len(body_bytes)
        }
    except Exception as e:
        return {"status_code": 0, "headers": {}, "body": "", "error": str(e)}

class RaceWorker(threading.Thread):
    def __init__(self, thread_id: int, host: str, port: int, use_ssl: bool, 
                 pre_bytes: bytes, last_byte: bytes, 
                 barrier: threading.Barrier, results: list, timeout: int = 15):
        super().__init__()
        self.thread_id = thread_id
        self.host = host
        self.port = port
        self.use_ssl = use_ssl
        self.pre_bytes = pre_bytes
        self.last_byte = last_byte
        self.barrier = barrier
        self.results = results
        self.timeout = timeout

    def run(self):
        sock = None
        t_start = 0.0
        t_sent = 0.0
        t_done = 0.0
        res_data = b""

        try:
            # 1. Open raw connection
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw_sock.settimeout(self.timeout)
            if self.use_ssl:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)
            else:
                sock = raw_sock

            sock.connect((self.host, self.port))
            # Enable TCP_NODELAY to avoid Nagle's algorithm buffering
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

            # 2. Pre-flight: send all bytes except the last byte
            if self.pre_bytes:
                sock.sendall(self.pre_bytes)

            # 3. Synchronize on barrier across all N workers
            self.barrier.wait()

            # 4. Instantaneous fire: release the final byte
            t_start = time.perf_counter()
            if self.last_byte:
                sock.sendall(self.last_byte)
            t_sent = time.perf_counter()

            # 5. Read response with proper Content-Length / EOF detection
            chunks = []
            sock.settimeout(self.timeout)
            expected_body_len = None
            header_end = -1
            total_bytes = 0

            while True:
                try:
                    chunk = sock.recv(4096)
                except (socket.timeout, socket.error):
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                total_bytes += len(chunk)
                data_so_far = b"".join(chunks)

                if header_end == -1:
                    h_idx = data_so_far.find(b"\r\n\r\n")
                    if h_idx != -1:
                        header_end = h_idx
                        headers_part = data_so_far[:header_end].lower()
                        cl_idx = headers_part.find(b"content-length:")
                        if cl_idx != -1:
                            cl_end = headers_part.find(b"\r\n", cl_idx)
                            cl_val = headers_part[cl_idx + 15:cl_end if cl_end != -1 else len(headers_part)].strip()
                            if cl_val.isdigit():
                                expected_body_len = int(cl_val)
                        else:
                            expected_body_len = -1

                if expected_body_len is not None and expected_body_len >= 0 and header_end != -1:
                    body_len = total_bytes - (header_end + 4)
                    if body_len >= expected_body_len:
                        break

            t_done = time.perf_counter()
            res_data = b"".join(chunks)

        except Exception as e:
            res_data = f"ERROR: {e}".encode("utf-8")
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass

        parsed = parse_http_response(res_data)
        body_hash = hashlib.sha256(parsed.get("body", "").encode("utf-8")).hexdigest()[:12]

        self.results.append({
            "thread_id": self.thread_id,
            "status_code": parsed.get("status_code", 0),
            "body": parsed.get("body", "")[:500],
            "body_hash": body_hash,
            "time_to_send_ms": round((t_sent - t_start) * 1000, 3) if t_start else 0,
            "time_to_response_ms": round((t_done - t_start) * 1000, 3) if t_start else 0,
            "error": parsed.get("error")
        })

class RaceEngine:
    def __init__(self, target_url: str, method: str = "POST", 
                 headers: dict = None, body: str = None, 
                 concurrency: int = 10, expected_success: int = 1, 
                 timeout: int = 15):
        self.target_url = target_url
        self.method = method.upper()
        self.headers = headers or {}
        self.body = body or ""
        self.concurrency = max(2, concurrency)
        self.expected_success = expected_success
        self.timeout = timeout

    def _prepare_rfc7230_request(self) -> tuple:
        parsed = urlparse(self.target_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        use_ssl = (parsed.scheme == "https")

        path = parsed.path or "/"
        if parsed.query:
            path += f"?{parsed.query}"

        req_headers = dict(self.headers)
        if "host" not in req_headers and "Host" not in req_headers:
            req_headers["Host"] = f"{host}:{port}" if parsed.port else host
        if "user-agent" not in req_headers and "User-Agent" not in req_headers:
            req_headers["User-Agent"] = "ARTEX-RaceEngine/1.0 (Microsecond Concurrency CRS)"
        if "connection" not in req_headers and "Connection" not in req_headers:
            req_headers["Connection"] = "close"

        body_bytes = self.body.encode("utf-8") if isinstance(self.body, str) else (self.body or b"")
        if self.method in ["POST", "PUT", "PATCH"] and body_bytes:
            if "content-length" not in req_headers and "Content-Length" not in req_headers:
                req_headers["Content-Length"] = str(len(body_bytes))

        header_lines = [f"{self.method} {path} HTTP/1.1"]
        for k, v in req_headers.items():
            header_lines.append(f"{k}: {v}")
        header_lines.append("")
        header_lines.append("")

        full_raw = "\r\n".join(header_lines).encode("iso-8859-1") + body_bytes
        if len(full_raw) > 1:
            pre_bytes = full_raw[:-1]
            last_byte = full_raw[-1:]
        else:
            pre_bytes = b""
            last_byte = full_raw

        return host, port, use_ssl, pre_bytes, last_byte

    def run(self) -> dict:
        host, port, use_ssl, pre_bytes, last_byte = self._prepare_rfc7230_request()

        sys.stderr.write(f"[*] Priming {self.concurrency} concurrent connections for Last-Byte Synchronization...\n")
        barrier = threading.Barrier(self.concurrency)
        results = []
        threads = []

        for i in range(self.concurrency):
            t = RaceWorker(
                thread_id=i,
                host=host,
                port=port,
                use_ssl=use_ssl,
                pre_bytes=pre_bytes,
                last_byte=last_byte,
                barrier=barrier,
                results=results,
                timeout=self.timeout
            )
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        # Telemetry & Anomaly Analysis
        status_counts = collections.Counter(r["status_code"] for r in results)
        successful_statuses = [200, 201, 204]
        success_count = sum(status_counts.get(s, 0) for s in successful_statuses)

        response_times = [r["time_to_response_ms"] for r in results if r["time_to_response_ms"] > 0]
        min_time = min(response_times) if response_times else 0
        max_time = max(response_times) if response_times else 0
        spread_ms = round(max_time - min_time, 3)

        body_hashes = set(r["body_hash"] for r in results)

        # Evaluation
        is_vulnerable = False
        vuln_type = "NONE"
        severity = "NONE"
        description = ""

        if success_count > self.expected_success:
            is_vulnerable = True
            vuln_type = "Limit Overrun / Race Condition"
            severity = "HIGH" if success_count == self.expected_success + 1 else "CRITICAL"
            description = (
                f"Concurrency limit overrun verified: Operation succeeded {success_count} times "
                f"(expected max: {self.expected_success}). "
                f"Microsecond burst arrival spread was {spread_ms}ms."
            )
        else:
            description = (
                f"Concurrency check enforced: {success_count} successes out of {self.concurrency} requests "
                f"(threshold: {self.expected_success})."
            )

        report = {
            "target": {
                "url": self.target_url,
                "method": self.method,
                "concurrency": self.concurrency,
                "expected_success": self.expected_success
            },
            "summary": {
                "is_vulnerable": is_vulnerable,
                "vulnerability_type": vuln_type,
                "severity": severity,
                "description": description,
                "success_count": success_count,
                "status_distribution": dict(status_counts),
                "arrival_spread_ms": spread_ms,
                "unique_response_bodies": len(body_hashes)
            },
            "telemetry": results
        }
        return report

def main():
    parser = argparse.ArgumentParser(description="ARTEX Microsecond-Synchronized Race Condition Engine")
    parser.add_argument("--url", required=True, help="Target URL to test")
    parser.add_argument("--method", default="POST", help="HTTP Method (default: POST)")
    parser.add_argument("--headers", default="{}", help="JSON string or file path for HTTP headers")
    parser.add_argument("--body", default="", help="HTTP request body payload")
    parser.add_argument("--concurrency", type=int, default=10, help="Number of synchronized parallel requests (default: 10)")
    parser.add_argument("--expected-success", type=int, default=1, help="Maximum legitimate success count (default: 1)")
    parser.add_argument("--timeout", type=int, default=15, help="Socket timeout in seconds (default: 15)")
    parser.add_argument("--out-json", default="./race_condition_report.json", help="Path to save output report JSON")

    args = parser.parse_args()

    # Parse headers
    headers = {}
    if args.headers.strip().startswith("{"):
        try:
            headers = json.loads(args.headers)
        except Exception:
            pass
    elif os.path.exists(args.headers):
        try:
            with open(args.headers, "r", encoding="utf-8") as f:
                headers = json.load(f)
        except Exception:
            pass

    engine = RaceEngine(
        target_url=args.url,
        method=args.method,
        headers=headers,
        body=args.body,
        concurrency=args.concurrency,
        expected_success=args.expected_success,
        timeout=args.timeout
    )

    report = engine.run()

    out_path = os.path.abspath(args.out_json)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    sys.stderr.write(f"[+] Concurrency test complete. Report written to {out_path}\n")
    print(json.dumps(report["summary"], indent=2))

if __name__ == "__main__":
    main()
