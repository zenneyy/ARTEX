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
from pathlib import Path

# Import grammar engine
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from grammar_engine import GrammarJSON, GrammarTLV, GrammarHTTP

def is_service_alive(host: str, port: int, proto: str = "tcp", timeout: float = 1.0) -> bool:
    """Probes whether the target port accepts connections."""
    if proto == "udp":
        # UDP is connectionless; assume alive unless ICMP port unreachable is received
        return True
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        s.close()
        return True
    except Exception:
        return False

def run_fuzz_session(
    host: str,
    port: int,
    proto: str,
    grammar: str,
    iterations: int,
    timeout: float,
    out_dir: str
) -> dict:
    """Executes stateful protocol fuzzing loop."""
    p = Path(out_dir).resolve()
    p.mkdir(parents=True, exist_ok=True)

    crashes = []
    total_execs = 0
    start_time = time.time()

    # Pre-check liveliness
    if not is_service_alive(host, port, proto, timeout=2.0):
        return {
            "status": "error",
            "message": f"Target service at {host}:{port} is unreachable prior to fuzzing."
        }

    for i in range(iterations):
        total_execs += 1
        session_log = []
        crashed = False

        # Generate mutated stage payload
        if grammar == "json":
            payload = GrammarJSON.generate_seed(i)
        elif grammar in ["tlv", "binary"]:
            payload = GrammarTLV.generate_seed(i)
        elif grammar == "http":
            payload = GrammarHTTP.generate_seed(i)
        else:
            payload = f"CMD_PING_STAGE_{i}\r\n".encode("utf-8")

        try:
            if proto == "tcp":
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(timeout)
                s.connect((host, port))

                # Stage 1: Handshake
                s.sendall(b"HELO_ARTEX_PROBE\r\n")
                session_log.append({"stage": "handshake", "data": "HELO_ARTEX_PROBE"})
                try:
                    resp1 = s.recv(512)
                    session_log.append({"stage": "handshake_resp", "data_len": len(resp1)})
                except socket.timeout:
                    pass

                # Stage 2: Mutated Command Payload
                s.sendall(payload)
                session_log.append({"stage": "mutated_payload", "data_len": len(payload)})
                try:
                    resp2 = s.recv(1024)
                    session_log.append({"stage": "payload_resp", "data_len": len(resp2)})
                except socket.timeout:
                    pass

                s.close()

            else: # UDP
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(timeout)
                s.sendto(payload, (host, port))
                session_log.append({"stage": "udp_payload", "data_len": len(payload)})
                try:
                    resp, _ = s.recvfrom(1024)
                    session_log.append({"stage": "udp_resp", "data_len": len(resp)})
                except socket.timeout:
                    pass
                s.close()

        except (ConnectionResetError, ConnectionRefusedError, BrokenPipeError) as e:
            # Possible crash! Check if daemon died
            time.sleep(0.2)
            if not is_service_alive(host, port, proto, timeout=1.0):
                crashed = True
                crash_file = p / f"crash_iter_{i+1:04d}.session"
                with open(crash_file, "wb") as cf:
                    cf.write(payload)

                crashes.append({
                    "iteration": i + 1,
                    "error": str(e),
                    "session_file": str(crash_file),
                    "session_log": session_log
                })
                break

        # Check liveliness periodically every 50 iterations
        if i % 50 == 0 and i > 0:
            if not is_service_alive(host, port, proto, timeout=1.0):
                crashes.append({
                    "iteration": i + 1,
                    "error": "Daemon terminated / unreachable",
                    "session_log": session_log
                })
                break

    duration = time.time() - start_time
    rate = total_execs / duration if duration > 0 else 0

    return {
        "status": "success",
        "target": f"{host}:{port}",
        "protocol": proto,
        "grammar": grammar,
        "iterations_completed": total_execs,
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
    parser.add_argument("--grammar", choices=["json", "tlv", "binary", "http", "raw"], default="json", help="Payload grammar")
    parser.add_argument("--iterations", type=int, default=50, help="Number of test iterations")
    parser.add_argument("--timeout", type=float, default=1.5, help="Socket timeout in seconds")
    parser.add_argument("--out-dir", default="./protocol_fuzz_out", help="Output directory")

    args = parser.parse_args()
    res = run_fuzz_session(
        args.host,
        args.port,
        args.proto,
        args.grammar,
        args.iterations,
        args.timeout,
        args.out_dir
    )
    print(json.dumps(res, indent=2))

if __name__ == "__main__":
    main()
