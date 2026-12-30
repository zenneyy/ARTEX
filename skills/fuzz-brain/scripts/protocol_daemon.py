#!/usr/bin/env python3
"""
protocol_daemon.py - Stateful Network Protocol Fuzzer
Executes multi-stage stateful fuzzing campaigns against network daemons (TCP/UDP),
monitors server liveliness, and captures replayable session dumps on crashes.
"""

import os
import sys
import re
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


_DELIM_CANDIDATES = (b"\r\n", b"\n", b"\x00", b";", b"|", b":", b"=", b",", b"\t", b" ")
_TOKEN_RE = re.compile(rb"(?:[A-Za-z_][A-Za-z0-9_.\-]{1,31}|[0-9a-fA-F]{6,48}|\d{1,12})")
_KV_RE = re.compile(rb"([A-Za-z_][A-Za-z0-9_.\-]{1,24})\s*[:=]\s*([^\r\n;|\x00, ]{1,48})")


def extract_response_tokens_and_delimiters(resp: bytes) -> tuple[list[bytes], list[bytes]]:
    """Extracts observed protocol tokens (session IDs, nonces, verbs, keys) and delimiters from server bytes."""
    if not resp:
        return [], []
    delims: list[bytes] = []
    for d in _DELIM_CANDIDATES:
        if d in resp and d not in delims:
            delims.append(d)

    tokens: list[bytes] = []
    seen: set[bytes] = set()

    def _add(tok: bytes):
        t = tok.strip()
        if t and len(t) <= 64 and t not in seen:
            seen.add(t)
            tokens.append(t)

    # Extract key=value / key:value pairs & values
    for km in _KV_RE.finditer(resp[:1024]):
        _add(km.group(1))
        _add(km.group(2))
        _add(km.group(1) + b"=" + km.group(2))

    # Extract JSON fields/string values if JSON-like
    if b"{" in resp and b"}" in resp:
        try:
            obj = json.loads(resp.decode("utf-8", errors="ignore"))
            if isinstance(obj, dict):
                for k, v in obj.items():
                    _add(str(k).encode("utf-8"))
                    if isinstance(v, (str, int, float)):
                        _add(str(v).encode("utf-8"))
        except Exception:
            pass

    # Extract general tokens/verbs/nonces
    for tm in _TOKEN_RE.finditer(resp[:1024]):
        _add(tm.group(0))

    # Binary prefix/opcode token if non-printable bytes present
    if any(b < 0x20 or b > 0x7E for b in resp[:8]) and len(resp) >= 2:
        _add(resp[:4] if len(resp) >= 4 else resp[:2])

    return tokens, delims


class ProtocolDFA:
    """
    Stateful DFA tracker that captures server tokens and delimiters across responses
    and mutates them cleanly across protocol states.
    """

    def __init__(self, grammar: str):
        self.grammar = grammar
        self.state = "INIT"
        self.states_visited: list[str] = ["INIT"]
        self.captured_tokens: list[bytes] = []
        self.captured_delimiters: list[bytes] = []
        self._token_set: set[bytes] = set()
        self._delim_set: set[bytes] = set()
        self.last_challenge_token: bytes = b""

    def _transition(self, new_state: str):
        self.state = new_state
        if new_state not in self.states_visited:
            self.states_visited.append(new_state)

    def observe_response(self, resp: bytes) -> dict:
        tokens, delims = extract_response_tokens_and_delimiters(resp)
        for d in delims:
            if d not in self._delim_set and len(self.captured_delimiters) < 16:
                self._delim_set.add(d)
                self.captured_delimiters.append(d)
        for t in tokens:
            if t not in self._token_set and len(self.captured_tokens) < 64:
                self._token_set.add(t)
                self.captured_tokens.append(t)

        low = resp.lower()
        # Capture challenge/nonce/session value when present
        kv = _KV_RE.search(resp)
        if kv:
            k_low = kv.group(1).lower()
            if any(w in k_low for w in (b"sess", b"tok", b"nonce", b"auth", b"chal", b"sid", b"cookie")):
                self.last_challenge_token = kv.group(2)
        elif tokens:
            for t in tokens:
                if len(t) >= 6 and t.upper() not in (b"ERR", b"ERROR", b"NOAUTH", b"DENIED", b"READY"):
                    self.last_challenge_token = t
                    break

        if b"noauth" in low or b"auth" in low or b"challenge" in low or b"login" in low or b"denied" in low:
            self._transition("CHALLENGE")
        elif b"ok" in low or b"welcome" in low or b"ready" in low or b"session" in low or b"200" in low:
            self._transition("AUTHENTICATED")
        elif b"err" in low or b"invalid" in low or b"unknown" in low:
            self._transition("COMMAND")
        else:
            self._transition("HANDSHAKE")

        return {"tokens": len(tokens), "delimiters": len(delims), "state": self.state}

    def mutate_payload(self, base_payload: bytes, idx: int) -> bytes:
        """Mutates payload using captured server tokens & delimiters across DFA states."""
        if not self.captured_tokens and not self.captured_delimiters:
            return base_payload

        delim = (
            self.captured_delimiters[idx % len(self.captured_delimiters)]
            if self.captured_delimiters
            else b"\r\n"
        )
        tok = (
            self.last_challenge_token
            if (self.last_challenge_token and idx % 3 == 0)
            else (self.captured_tokens[idx % len(self.captured_tokens)] if self.captured_tokens else b"ARTEX")
        )
        alt_delims = [b"\x00", b"\r\n\r\n", b"\n", b";", b"|", b" ", delim * 2]
        mut_delim = alt_delims[idx % len(alt_delims)]

        mode = idx % 5
        if self.grammar == "json" and base_payload.lstrip().startswith(b"{"):
            try:
                obj = json.loads(base_payload.decode("utf-8", errors="replace"))
                if isinstance(obj, dict):
                    obj["session_token"] = tok.decode("utf-8", errors="replace")
                    obj["dfa_state"] = self.state
                    obj["delim_fuzz"] = mut_delim.decode("latin1")
                    return json.dumps(obj).encode("utf-8")
            except Exception:
                pass

        if mode == 0:
            # Bind captured token + captured delimiter ahead of mutated command/payload
            return tok + delim + base_payload
        if mode == 1:
            # Delimiter confusion / smuggling across captured delimiter -> mutated delimiter
            swapped = base_payload.replace(b"\r\n", mut_delim).replace(b" ", mut_delim, 1)
            return tok + b"=" + tok + mut_delim + swapped
        if mode == 2:
            # Replay captured session/nonce token inside KV command frame
            return b"SESSION" + (delim if delim in (b":", b"=", b" ") else b"=") + tok + (b"\r\n" if delim in (b":", b"=") else delim) + base_payload
        if mode == 3:
            # Splice boundary / format / length stress alongside captured token
            return tok + delim + b"%s%s%n" + delim + (b"A" * 256) + delim
        # mode == 4: Mutate binary/text delimiter suffix with captured token
        return base_payload.rstrip(b"\r\n\x00") + mut_delim + tok + delim

    def build_stage_sequence(self, base_payload: bytes, next_payload: bytes, idx: int) -> list[bytes]:
        """Builds DFA-state-aware multi-stage packet sequence instead of static replay."""
        delim = self.captured_delimiters[0] if self.captured_delimiters else b"\r\n"
        line_end = delim if delim in (b"\r\n", b"\n", b"\x00", b";") else b"\r\n"

        if self.grammar == "redis":
            stage0 = b"AUTH ARTEX\r\n"
        elif self.grammar in ("http2", "grpc"):
            stage0 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        elif self.state == "CHALLENGE" and self.last_challenge_token:
            stage0 = b"AUTH " + self.last_challenge_token + line_end
        elif self.captured_tokens and idx > 0 and idx % 2 == 1:
            tok = self.captured_tokens[idx % len(self.captured_tokens)]
            stage0 = tok + line_end
        else:
            stage0 = b"HELO_ARTEX_PROBE" + line_end

        stage1 = self.mutate_payload(base_payload, idx)
        stage2 = self.mutate_payload(next_payload, idx + 1)
        return [stage0, stage1, stage2]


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
    """Executes stateful protocol fuzzing loop with response token/delimiter capture & DFA state mutation."""
    clean_host = _strip_host_brackets(host)
    allow_int = _allow_internal_targets()
    fmt_host = f"[{clean_host}]" if ":" in clean_host else clean_host
    _enforce_program_profile(f"{proto}://{fmt_host}:{int(port)}/", method="GET", allowed_schemes={"tcp", "udp", "http", "https"}, allow_internal=allow_int)
    _guard_host(clean_host, allow_internal=allow_int)
    eff_timeout = _scale_timeout(timeout)
    p = Path(out_dir).resolve()
    p.mkdir(parents=True, exist_ok=True)

    dfa = ProtocolDFA(grammar)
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
        raw_payload = generate_protocol_payload(grammar, i)
        next_raw_payload = generate_protocol_payload(grammar, i + 1)
        payload = dfa.mutate_payload(raw_payload, i)
        prev_shape_count = len(seen_response_shapes)

        try:
            if proto == "tcp":
                s = socket.create_connection((clean_host, int(port)), timeout=eff_timeout)
                s.settimeout(eff_timeout)

                stages = dfa.build_stage_sequence(raw_payload, next_raw_payload, i)
                for st_idx, st_bytes in enumerate(stages):
                    s.sendall(st_bytes)
                    session_log.append({"stage": f"stage_{st_idx}", "dfa_state": dfa.state, "data_len": len(st_bytes)})
                    try:
                        resp = s.recv(1024)
                        session_log.append({"stage": f"resp_{st_idx}", "data_len": len(resp)})
                        if resp:
                            seen_response_shapes.add((len(resp) // 16, resp[:24].hex()))
                            dfa.observe_response(resp)
                            # State-feedback: if server challenges AUTH/CAPA, adaptively inject state followup using captured token
                            low_r = resp.lower()
                            if st_idx == 0 and (b"noauth" in low_r or b"auth" in low_r or b"denied" in low_r or b"challenge" in low_r):
                                tok_arg = dfa.last_challenge_token or b"artex"
                                follow = (b"AUTH default " + tok_arg + b"\r\n") if grammar == "redis" else (b"AUTH " + tok_arg + b"\r\n")
                                s.sendall(follow)
                                session_log.append({"stage": "adaptive_auth", "dfa_state": dfa.state, "data_len": len(follow)})
                                try:
                                    auth_resp = s.recv(1024)
                                    if auth_resp:
                                        seen_response_shapes.add((len(auth_resp) // 16, auth_resp[:24].hex()))
                                        dfa.observe_response(auth_resp)
                                except socket.timeout:
                                    pass
                    except socket.timeout:
                        if st_idx >= 1:
                            break

                s.close()

            else:  # UDP
                s, sockaddr = _connect_udp_socket(clean_host, int(port), eff_timeout)
                s.sendto(payload, sockaddr)
                session_log.append({"stage": "udp_payload", "dfa_state": dfa.state, "data_len": len(payload)})
                try:
                    resp, _ = s.recvfrom(1024)
                    session_log.append({"stage": "udp_resp", "data_len": len(resp)})
                    if resp:
                        seen_response_shapes.add((len(resp) // 16, resp[:24].hex()))
                        dfa.observe_response(resp)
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
        "captured_tokens_count": len(dfa.captured_tokens),
        "captured_delimiters": [repr(d.decode("latin1")) for d in dfa.captured_delimiters],
        "dfa_states_visited": dfa.states_visited,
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
