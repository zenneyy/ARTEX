#!/usr/bin/env python3
"""
protocol_daemon.py - Stateful Network Protocol Fuzzer
Executes multi-stage stateful fuzzing campaigns against network daemons (TCP/UDP),
monitors server liveliness, and captures replayable session dumps on crashes.
"""

import os
import sys
import time
import socket
import select
import json
import argparse
from datetime import datetime, timezone
from pathlib import Path

# Import grammar engine
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from grammar_engine import GrammarJSON, GrammarTLV, GrammarHTTP

_COMMON_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "_common"))
if _COMMON_DIR not in sys.path:
    sys.path.insert(0, _COMMON_DIR)
from artex_guard import (
    allow_internal_targets as _allow_internal_targets,
    check_ssrf_host as _guard_host,
    enforce_program_profile as _enforce_program_profile,
    scale_timeout as _scale_timeout,
)


def _strip_host_brackets(host: str) -> str:
    return (host or "").strip().strip("[]")


def _connect_udp_socket(host: str, port: int, timeout: float):
    clean_host = _strip_host_brackets(host)
    infos = socket.getaddrinfo(clean_host, int(port), socket.AF_UNSPEC, socket.SOCK_DGRAM)
    if not infos:
        raise OSError(f"No UDP address resolved for {clean_host}:{port}")
    af, socktype, proto_num, _, sockaddr = infos[0]
    sock = socket.socket(af, socktype, proto_num)
    sock.settimeout(timeout)
    return sock, sockaddr


def is_service_alive(host: str, port: int, proto: str = "tcp", timeout: float = 1.0) -> bool:
    """Probes whether the target IPv4/IPv6 port accepts connections."""
    clean_host = _strip_host_brackets(host)
    _guard_host(clean_host, allow_internal=_allow_internal_targets())
    if proto == "udp":
        return True
    try:
        with socket.create_connection((clean_host, int(port)), timeout=_scale_timeout(timeout)):
            return True
    except Exception:
        return False

def generate_protocol_payload(grammar: str, idx: int) -> bytes:
    """Synthesize multi-protocol frames (JSON, TLV, HTTP, HTTP/2, gRPC, Redis, raw)."""
    if grammar == "json":
        return GrammarJSON.generate_seed(idx)
    if grammar in ("tlv", "binary"):
        return GrammarTLV.generate_seed(idx)
    if grammar == "http":
        return GrammarHTTP.generate_seed(idx)
    if grammar == "http2":
        preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        settings = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
        return preface + settings + GrammarTLV.generate_seed(idx)
    if grammar == "grpc":
        msg = GrammarJSON.generate_seed(idx)
        return b"\x00" + len(msg).to_bytes(4, "big") + msg
    if grammar == "redis":
        cmds = [
            f"*2\r\n$3\r\nGET\r\n$7\r\nkey_{idx}\r\n".encode(),
            f"*3\r\n$3\r\nSET\r\n$7\r\nkey_{idx}\r\n${len(str(idx))+1}\r\n{idx}!\r\n".encode(),
            b"*2\r\n$4\r\nEVAL\r\n$18\r\nreturn redis.call()\r\n",
        ]
        return cmds[idx % len(cmds)]
    return f"CMD_PING_STAGE_{idx}\r\n".encode("utf-8")


def run_fuzz_session(
    host: str,
    port: int,
    proto: str,
    grammar: str,
    iterations: int,
    timeout: float,
    out_dir: str,
    stream_telemetry: bool = False,
    plateau_timeout: float = 30.0,
) -> dict:
    """Executes stateful protocol fuzzing loop with response state tracking and live NDJSON telemetry."""
    clean_host = _strip_host_brackets(host)
    allow_int = _allow_internal_targets()
    fmt_host = f"[{clean_host}]" if ":" in clean_host else clean_host
    _enforce_program_profile(f"{proto}://{fmt_host}:{int(port)}/", method="GET", allowed_schemes={"tcp", "udp", "http", "https"}, allow_internal=allow_int)
    _guard_host(clean_host, allow_internal=allow_int)
    eff_timeout = _scale_timeout(timeout)
    p = Path(out_dir).resolve()
    p.mkdir(parents=True, exist_ok=True)

    crashes = []
    seen_response_shapes = set()
    total_execs = 0
    start_time = time.time()
    last_new_state_time = start_time
    last_telemetry_time = start_time
    stagnation_emitted = False

    def _emit_ndjson(obj: dict):
        if stream_telemetry:
            print(json.dumps(obj), flush=True)

    # Pre-check liveliness
    if not is_service_alive(host, port, proto, timeout=2.0):
        err_res = {
            "status": "error",
            "message": f"Target service at {host}:{port} is unreachable prior to fuzzing."
        }
        _emit_ndjson(err_res)
        return err_res

    for i in range(iterations):
        total_execs += 1
        session_log = []
        payload = generate_protocol_payload(grammar, i)
        prev_shape_count = len(seen_response_shapes)

        try:
            if proto == "tcp":
                s = socket.create_connection((clean_host, int(port)), timeout=eff_timeout)
                s.settimeout(eff_timeout)

                # Multi-stage stateful DFA progression: handshake -> optional state-driven transitions -> mutated payloads
                stages = [
                    b"AUTH ARTEX\r\n" if grammar == "redis" else (
                        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" if grammar in ("http2", "grpc") else b"HELO_ARTEX_PROBE\r\n"
                    ),
                    payload,
                    generate_protocol_payload(grammar, i + 1),
                ]
                for st_idx, st_bytes in enumerate(stages):
                    s.sendall(st_bytes)
                    session_log.append({"stage": f"stage_{st_idx}", "data_len": len(st_bytes)})
                    try:
                        resp = s.recv(1024)
                        session_log.append({"stage": f"resp_{st_idx}", "data_len": len(resp)})
                        if resp:
                            seen_response_shapes.add((len(resp) // 16, resp[:24].hex()))
                            # State-feedback: if server challenges AUTH/CAPA, adaptively inject state followup
                            low_r = resp.lower()
                            if st_idx == 0 and (b"noauth" in low_r or b"auth" in low_r or b"denied" in low_r):
                                follow = b"AUTH default artex\r\n" if grammar == "redis" else b"USER admin\r\n"
                                s.sendall(follow)
                                session_log.append({"stage": "adaptive_auth", "data_len": len(follow)})
                    except socket.timeout:
                        if st_idx >= 1:
                            break

                s.close()

            else: # UDP
                s, sockaddr = _connect_udp_socket(clean_host, int(port), eff_timeout)
                s.sendto(payload, sockaddr)
                session_log.append({"stage": "udp_payload", "data_len": len(payload)})
                try:
                    resp, _ = s.recvfrom(1024)
                    session_log.append({"stage": "udp_resp", "data_len": len(resp)})
                    if resp:
                        seen_response_shapes.add((len(resp) // 16, resp[:24].hex()))
                except socket.timeout:
                    pass
                s.close()

        except (ConnectionResetError, ConnectionRefusedError, BrokenPipeError) as e:
            # Possible crash! Check if daemon died
            time.sleep(0.2)
            if not is_service_alive(host, port, proto, timeout=1.0):
                crash_file = p / f"crash_iter_{i+1:04d}.session"
                with open(crash_file, "wb") as cf:
                    cf.write(payload)

                crash_rec = {
                    "iteration": i + 1,
                    "error": str(e),
                    "session_file": str(crash_file),
                    "session_log": session_log
                }
                crashes.append(crash_rec)
                _emit_ndjson({
                    "event": "CRASH_DETECTED",
                    "crash_type": "protocol-daemon-crash",
                    "fault_address": f"{host}:{port}",
                    "trace_excerpt": f"{e} | stages={json.dumps(session_log)}",
                    "crash_input_path": str(crash_file),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })
                break

        now = time.time()
        if len(seen_response_shapes) > prev_shape_count:
            last_new_state_time = now
            stagnation_emitted = False

        # Check liveliness periodically every 50 iterations
        if i % 50 == 0 and i > 0:
            if not is_service_alive(host, port, proto, timeout=1.0):
                crash_file = p / f"crash_iter_{i+1:04d}.session"
                with open(crash_file, "wb") as cf:
                    cf.write(payload)
                crash_rec = {
                    "iteration": i + 1,
                    "error": "Daemon terminated / unreachable",
                    "session_file": str(crash_file),
                    "session_log": session_log
                }
                crashes.append(crash_rec)
                _emit_ndjson({
                    "event": "CRASH_DETECTED",
                    "crash_type": "protocol-daemon-unreachable",
                    "fault_address": f"{host}:{port}",
                    "trace_excerpt": f"Daemon terminated / unreachable | stages={json.dumps(session_log)}",
                    "crash_input_path": str(crash_file),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })
                break

        # Emit live NDJSON telemetry and stagnation event
        if stream_telemetry:
            elapsed_stag = now - last_new_state_time
            if plateau_timeout > 0 and elapsed_stag >= plateau_timeout and not stagnation_emitted:
                stagnation_emitted = True
                _emit_ndjson({
                    "event": "STAGNATION_EVENT",
                    "stagnation_seconds": round(elapsed_stag, 2),
                    "last_coverage": {
                        "total_execs": total_execs,
                        "edge_cov": len(seen_response_shapes),
                        "corpus_count": len(seen_response_shapes),
                    },
                    "corpus_dir": str(p),
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                })
            if (now - last_telemetry_time) >= 0.5 or i == iterations - 1:
                last_telemetry_time = now
                elapsed = max(0.01, now - start_time)
                _emit_ndjson({
                    "is_running": True,
                    "total_execs": total_execs,
                    "execs_per_sec": int(round(total_execs / elapsed)),
                    "current_coverage": len(seen_response_shapes),
                    "corpus_count": len(seen_response_shapes),
                    "runtime_seconds": round(elapsed, 2),
                    "is_stagnated": stagnation_emitted,
                })

    duration = time.time() - start_time
    rate = total_execs / duration if duration > 0 else 0

    return {
        "status": "success",
        "target": f"{host}:{port}",
        "protocol": proto,
        "grammar": grammar,
        "iterations_completed": total_execs,
        "unique_response_states": len(seen_response_shapes),
        "duration_seconds": round(duration, 2),
        "exec_per_sec": round(rate, 2),
        "crashes_detected": len(crashes),
        "crashes": crashes
    }

def main():
    parser = argparse.ArgumentParser(description="Stateful Network Protocol Fuzzer")
    parser.add_argument("--host", default="127.0.0.1", help="Target service host")
    parser.add_argument("--port", type=int, required=True, help="Target service port")
    parser.add_argument("--proto", choices=["tcp", "udp"], default="tcp", help="Network transport")
    parser.add_argument("--grammar", choices=["json", "tlv", "binary", "http", "http2", "grpc", "redis", "raw"], default="json", help="Payload grammar")
    parser.add_argument("--iterations", type=int, default=200, help="Number of test iterations")
    parser.add_argument("--timeout", type=float, default=1.5, help="Socket timeout in seconds")
    parser.add_argument("--plateau-timeout", type=float, default=30.0, help="Seconds without new response states before emitting STAGNATION_EVENT")
    parser.add_argument("--out-dir", default="./protocol_fuzz_out", help="Output directory")
    parser.add_argument("--stream", action="store_true", help="Emit live NDJSON telemetry")

    args = parser.parse_args()
    res = run_fuzz_session(
        args.host,
        args.port,
        args.proto,
        args.grammar,
        args.iterations,
        args.timeout,
        args.out_dir,
        stream_telemetry=args.stream,
        plateau_timeout=args.plateau_timeout,
    )
    if args.stream:
        print(json.dumps(res), flush=True)
    else:
        print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()
