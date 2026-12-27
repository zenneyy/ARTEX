#!/usr/bin/env python3
# skills/web-hunter/scripts/race_engine.py
# Microsecond-Synchronized Concurrency & Single-Packet Race Testing Engine
# Targets: Time-of-Check to Time-of-Use (TOCTOU), Limit Overruns, Double-Spend,
# One-Time Token Exhaustion, and State Machine Desynchronization.

import argparse
import base64
import collections
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.request
from urllib.parse import urlparse

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (
    check_ssrf_url as _guard_url,
    ScopedRedirectHandler as _ScopedRedirectHandler,
    enforce_program_profile as _enforce_program_profile,
)


def _check_ssrf_target(host_or_url: str, method: str = "GET", is_race: bool = False, skip_dns: bool = False):
    cleaned_raw = (host_or_url or "").strip()
    if not cleaned_raw:
        raise ValueError("blocked empty SSRF target")
    if "://" in cleaned_raw:
        _enforce_program_profile(cleaned_raw, method=method, is_race=is_race, skip_dns=skip_dns)
        _guard_url(cleaned_raw, skip_dns=skip_dns)
        return
    scheme = "https" if cleaned_raw.endswith(":443") else "http"
    target_host = cleaned_raw
    if not cleaned_raw.startswith("["):
        try:
            if isinstance(ipaddress.ip_address(cleaned_raw), ipaddress.IPv6Address):
                target_host = f"[{cleaned_raw}]"
        except ValueError:
            pass
    probe_u = f"{scheme}://{target_host}/"
    _enforce_program_profile(probe_u, method=method, is_race=is_race, skip_dns=skip_dns)
    _guard_url(probe_u, skip_dns=skip_dns)

def _decode_chunked_body(raw_body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    n = len(raw_body)
    while pos < n:
        line_end = raw_body.find(b"\r\n", pos)
        if line_end == -1:
            break
        size_token = raw_body[pos:line_end].split(b";", 1)[0].strip()
        try:
            chunk_len = int(size_token, 16)
        except ValueError:
            return raw_body
        pos = line_end + 2
        if chunk_len == 0:
            break
        if pos + chunk_len > n:
            out.extend(raw_body[pos:])
            break
        out.extend(raw_body[pos:pos + chunk_len])
        pos += chunk_len + 2
    return bytes(out)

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

        if "chunked" in headers.get("transfer-encoding", "").lower():
            body_bytes = _decode_chunked_body(body_bytes)

        return {
            "status_code": status_code,
            "headers": headers,
            "body": body_bytes.decode("utf-8", errors="replace"),
            "content_length": len(body_bytes)
        }
    except Exception as e:
        return {"status_code": 0, "headers": {}, "body": "", "error": str(e)}

def _open_proxied_socket(host: str, port: int, proxy_url: str, timeout: int, insecure_tls: bool = False) -> socket.socket:
    if not proxy_url:
        return socket.create_connection((host, port), timeout=timeout)
    pu = urlparse(proxy_url)
    p_host = pu.hostname or "127.0.0.1"
    p_port = pu.port or (443 if pu.scheme == "https" else 8080)
    raw = socket.create_connection((p_host, p_port), timeout=timeout)
    raw.settimeout(timeout)
    if pu.scheme == "https":
        ctx = ssl.create_default_context()
        if insecure_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        raw = ctx.wrap_socket(raw, server_hostname=p_host)
    target_hdr = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    req_lines = [f"CONNECT {target_hdr} HTTP/1.1", f"Host: {target_hdr}"]
    if pu.username is not None:
        pw = pu.password or ""
        tok = base64.b64encode(f"{pu.username}:{pw}".encode("utf-8")).decode("ascii")
        req_lines.append(f"Proxy-Authorization: Basic {tok}")
    req_lines.extend(["", ""])
    raw.sendall("\r\n".join(req_lines).encode("ascii"))
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 8192:
        chunk = raw.recv(1024)
        if not chunk:
            break
        buf += chunk
    status_line = buf.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
    if " 200 " not in status_line and not status_line.endswith(" 200"):
        raw.close()
        raise ConnectionError(f"Proxy CONNECT failed: {status_line}")
    return raw


class RaceWorker(threading.Thread):
    def __init__(self, thread_id: int, host: str, port: int, use_ssl: bool,
                 pre_bytes: bytes, last_byte: bytes,
                 barrier: threading.Barrier, results: list, timeout: int = 15, insecure_tls: bool = False, proxy_url: str = ""):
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
        self.insecure_tls = insecure_tls or os.environ.get("ARTEX_INSECURE_TLS") == "1"
        self.proxy_url = (proxy_url or "").strip()

    def run(self):
        sock = None
        t_start = 0.0
        t_sent = 0.0
        t_done = 0.0
        res_data = b""

        reached_barrier = False
        try:
            # 1. Open raw dual-stack IPv4/IPv6 (or HTTP CONNECT proxied) connection
            raw_sock = _open_proxied_socket(self.host, self.port, self.proxy_url, self.timeout, self.insecure_tls)
            raw_sock.settimeout(self.timeout)
            if self.use_ssl:
                ctx = ssl.create_default_context()
                if self.insecure_tls:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(raw_sock, server_hostname=self.host)
            else:
                sock = raw_sock

            # Enable TCP_NODELAY to avoid Nagle's algorithm buffering
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

            # 2. Pre-flight: send all bytes except the last byte
            if self.pre_bytes:
                sock.sendall(self.pre_bytes)

            # 3. Synchronize on barrier across all N workers with bounded timeout
            reached_barrier = True
            self.barrier.wait(timeout=max(1.0, float(self.timeout)))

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
                elif header_end != -1 and b"transfer-encoding: chunked" in data_so_far[:header_end].lower():
                    body_part = data_so_far[header_end + 4:]
                    if body_part.endswith(b"\r\n0\r\n\r\n") or body_part == b"0\r\n\r\n":
                        break

            t_done = time.perf_counter()
            res_data = b"".join(chunks)

        except Exception as e:
            if not reached_barrier:
                try:
                    self.barrier.abort()
                except Exception:
                    pass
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
                 timeout: int = 15, insecure_tls: bool = False, proxy: str = ""):
        self.target_url = target_url
        self.method = method.upper()
        self.headers = headers or {}
        self.body = body or ""
        self.concurrency = max(2, concurrency)
        self.expected_success = expected_success
        self.timeout = timeout
        self.insecure_tls = insecure_tls
        self.verify_url = ""
        self.proxy = (proxy or os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or "").strip()

    @staticmethod
    def _normalize_body_text(body: str) -> str:
        norm = re.sub(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', '<UUID>', body or "")
        norm = re.sub(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?', '<TS>', norm)
        norm = re.sub(r'\b\d{10,16}\b', '<NUM>', norm)
        return norm.strip()

    def _prepare_rfc7230_request(self) -> tuple:
        parsed = urlparse(self.target_url)
        host = parsed.hostname or "127.0.0.1"
        _check_ssrf_target(self.target_url, method=self.method, is_race=True, skip_dns=bool(self.proxy))
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        use_ssl = (parsed.scheme == "https")

        path = parsed.path or "/"
        if parsed.query:
            path += f"?{parsed.query}"

        req_headers = dict(self.headers)
        host_hdr = f"[{host}]" if ":" in host else host
        if "host" not in req_headers and "Host" not in req_headers:
            req_headers["Host"] = f"{host_hdr}:{port}" if parsed.port else host_hdr
        if "user-agent" not in req_headers and "User-Agent" not in req_headers:
            req_headers["User-Agent"] = os.environ.get("ARTEX_OPSEC_USER_AGENT") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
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

    def _try_http2_single_packet_race(self, host: str, port: int, use_ssl: bool, parsed) -> list | None:
        """True HTTP/2 single-packet multiplexing over a single TLS connection when h2 + ALPN h2 are supported."""
        if not use_ssl:
            return None
        try:
            import h2.connection
            import h2.config
            import h2.events
        except ImportError:
            return None
        try:
            ctx = ssl.create_default_context()
            if self.insecure_tls:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["h2"])
            raw = _open_proxied_socket(host, port, self.proxy, self.timeout, self.insecure_tls)
            sock = ctx.wrap_socket(raw, server_hostname=host)
            if sock.selected_alpn_protocol() != "h2":
                sock.close()
                return None
            conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
            conn.initiate_connection()
            sock.sendall(conn.data_to_send())

            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            auth_host = f"[{host}]" if ":" in host else host
            hdrs = [
                (":method", self.method.upper()),
                (":authority", auth_host if port in (80, 443) else f"{auth_host}:{port}"),
                (":scheme", "https"),
                (":path", path),
            ]
            for k, v in (self.headers or {}).items():
                kl = str(k).lower()
                if kl not in ("host", "connection", "content-length") and not kl.startswith(":"):
                    hdrs.append((kl, str(v)))
            body_bytes = (self.body or "").encode("utf-8")
            stream_ids = []
            # Stage all HEADERS + partial DATA (all minus final byte) cleanly into h2 outbound frames first
            for i in range(self.concurrency):
                sid = 1 + i * 2
                stream_ids.append(sid)
                if body_bytes:
                    conn.send_headers(sid, hdrs, end_stream=False)
                    if len(body_bytes) > 1:
                        conn.send_data(sid, body_bytes[:-1], end_stream=False)
                else:
                    conn.send_headers(sid, hdrs, end_stream=True)
            if body_bytes:
                # Flush initial pre-sync frames, then flush all final DATA end_stream=True bytes in ONE TCP write!
                pre_wire = conn.data_to_send()
                if pre_wire:
                    sock.sendall(pre_wire)
                for sid in stream_ids:
                    conn.send_data(sid, body_bytes[-1:], end_stream=True)
            single_pkt = conn.data_to_send()
            t_sent = time.monotonic()
            sock.sendall(single_pkt)

            responses = {sid: {"status": 0, "body": bytearray(), "done_ms": 0.0} for sid in stream_ids}
            ended = set()
            sock.settimeout(float(self.timeout))
            while len(ended) < len(stream_ids):
                chunk = sock.recv(65536)
                if not chunk:
                    break
                for ev in conn.receive_data(chunk):
                    if isinstance(ev, h2.events.ResponseReceived):
                        if responses[ev.stream_id]["done_ms"] == 0.0:
                            responses[ev.stream_id]["done_ms"] = round((time.monotonic() - t_sent) * 1000, 3)
                        for hn, hv in ev.headers:
                            if (hn.decode() if isinstance(hn, bytes) else hn) == ":status":
                                responses[ev.stream_id]["status"] = int(hv.decode() if isinstance(hv, bytes) else hv)
                    elif isinstance(ev, h2.events.DataReceived):
                        responses[ev.stream_id]["body"].extend(ev.data)
                        conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    elif isinstance(ev, h2.events.StreamEnded):
                        responses[ev.stream_id]["done_ms"] = round((time.monotonic() - t_sent) * 1000, 3)
                        ended.add(ev.stream_id)
                out_ack = conn.data_to_send()
                if out_ack:
                    sock.sendall(out_ack)
            sock.close()
            out = []
            for idx, sid in enumerate(stream_ids):
                b = bytes(responses[sid]["body"])
                out.append({
                    "thread_id": idx,
                    "status_code": responses[sid]["status"],
                    "content_length": len(b),
                    "body_hash": hashlib.sha256(b).hexdigest()[:12],
                    "body": b[:500].decode("utf-8", errors="replace"),
                    "time_to_response_ms": responses[sid]["done_ms"] or round((time.monotonic() - t_sent) * 1000, 3),
                    "transport": "h2_single_packet",
                })
            return out
        except Exception:
            return None

    def _fetch_verify_state(self) -> dict | None:
        if not self.verify_url:
            return None
        try:
            _check_ssrf_target(self.verify_url, skip_dns=bool(self.proxy))
            req_v = urllib.request.Request(self.verify_url, headers=self.headers, method="GET")
            handlers = [_ScopedRedirectHandler(skip_dns=bool(self.proxy))]
            if self.proxy:
                handlers.append(urllib.request.ProxyHandler({"http": self.proxy, "https": self.proxy}))
            if self.insecure_tls or os.environ.get("ARTEX_INSECURE_TLS") == "1":
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                handlers.append(urllib.request.HTTPSHandler(context=ctx))
            opener = urllib.request.build_opener(*handlers)
            with opener.open(req_v, timeout=self.timeout) as vresp:
                return {"status": vresp.status, "body": vresp.read(4096).decode("utf-8", errors="replace")}
        except Exception as ve:
            return {"error": str(ve)}

    def run(self) -> dict:
        pre_verify = self._fetch_verify_state()
        parsed = urlparse(self.target_url)
        host, port, use_ssl, pre_bytes, last_byte = self._prepare_rfc7230_request()

        results = self._try_http2_single_packet_race(host, port, use_ssl, parsed)
        if results is None:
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
                    timeout=self.timeout,
                    insecure_tls=self.insecure_tls,
                    proxy_url=self.proxy,
                )
                threads.append(t)
                t.start()

            for t in threads:
                t.join(timeout=max(5.0, float(self.timeout) * 2.0 + 5.0))

        # Telemetry & Anomaly Analysis (filter false-positive HTTP 200 soft-rejections & verify normalized bodies)
        status_counts = collections.Counter(r["status_code"] for r in results)
        successful_statuses = [200, 201, 204]
        soft_reject_re = re.compile(
            r'(?i)\b(?:already\s+(?:claimed|redeemed|processed|used|exists)|duplicate\s+(?:request|order|transaction)|'
            r'insufficient\s+(?:balance|funds|credit|quota)|quota\s+exceeded|rate.?limit(?:ed)?|'
            r'account\s+locked|resource\s+locked|conflict)\b|'
            r'\"(?:ok|success)\"\s*:\s*false|'
            r'\"errors?\"\s*:\s*(?:\"[^\"]+\"|true|\{|\[[^\]]+\])|'
            r'\"failed\"\s*:\s*(?:true|[1-9]\d*|\"[^\"]+\")|'
            r'\"status\"\s*:\s*\"(?:error|failed|rejected|denied)\"'
        )
        confirmed_success_hashes = set()
        effective_success_count = 0
        for r in results:
            if r["status_code"] not in successful_statuses:
                continue
            btxt = r.get("body", "") or r.get("body_preview", "") or ""
            if soft_reject_re.search(btxt):
                continue
            effective_success_count += 1
            norm_b = self._normalize_body_text(btxt)
            confirmed_success_hashes.add(hashlib.sha256(norm_b.encode("utf-8", errors="replace")).hexdigest()[:12])

        success_count = effective_success_count
        verify_delta = self._fetch_verify_state()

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

        has_distinct_success = len(confirmed_success_hashes) > 1
        app_reject_count = sum(
            1 for r in results
            if r["status_code"] not in (200, 201, 204, 429, 502, 503, 504)
            or (r["status_code"] in (200, 201, 204) and bool(soft_reject_re.search(r.get("body", "") or r.get("body_preview", "") or "")))
        )
        # Only count true application concurrency contention (e.g. 409/400/soft-rejects alongside 2xx wins),
        # never infrastructure 429/503 rate limits on idempotent endpoints.
        has_partial_exclusion = (app_reject_count > 0) and (effective_success_count > 0)
        has_verify_delta = bool(
            pre_verify and verify_delta and "error" not in pre_verify and "error" not in verify_delta
            and self._normalize_body_text(pre_verify.get("body", "")) != self._normalize_body_text(verify_delta.get("body", ""))
        )
        # Require either multiple distinct normalized success bodies, state delta on verify_url,
        # or mixed win/reject contention across the burst (rejecting identical static idempotent 200s).
        if success_count > self.expected_success and (has_distinct_success or has_verify_delta or has_partial_exclusion):
            is_vulnerable = True
            vuln_type = "Limit Overrun / Race Condition"
            severity = "HIGH" if success_count == self.expected_success + 1 else "CRITICAL"
            description = (
                f"Concurrency limit overrun verified: {success_count} effective 2xx successes "
                f"(unique normalized bodies={len(confirmed_success_hashes)}, expected max: {self.expected_success}). "
                f"Microsecond burst arrival spread was {spread_ms}ms."
            )
        else:
            description = (
                f"Concurrency check enforced: {success_count} effective successes out of {self.concurrency} requests "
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
                "unique_confirmed_bodies": len(confirmed_success_hashes),
                "status_distribution": dict(status_counts),
                "arrival_spread_ms": spread_ms,
                "unique_response_bodies": len(body_hashes),
                "verify_state": verify_delta,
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
    parser.add_argument("--insecure", action="store_true", help="Allow self-signed/invalid TLS certificates")
    parser.add_argument("--verify-url", default="", help="Optional post-race verification URL to inspect final state")
    parser.add_argument("--proxy", default="", help="Optional HTTP CONNECT proxy URL")
    parser.add_argument("--allow-private-lab", action="store_true", help="Permit RFC1918/loopback targets when authorized by scope governor")
    parser.add_argument("--strict-dns", action="store_true", help="Fail closed when DNS resolution fails")

    args = parser.parse_args()
    if args.allow_private_lab:
        os.environ["ARTEX_ALLOW_INTERNAL_TARGETS"] = "1"
    if args.strict_dns:
        os.environ["ARTEX_STRICT_DNS"] = "1"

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
        timeout=args.timeout,
        insecure_tls=args.insecure,
        proxy=args.proxy,
    )
    engine.verify_url = args.verify_url or ""

    report = engine.run()

    out_path = os.path.abspath(args.out_json)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    sys.stderr.write(f"[+] Concurrency test complete. Report written to {out_path}\n")
    print(json.dumps(report["summary"], indent=2))

if __name__ == "__main__":
    main()
