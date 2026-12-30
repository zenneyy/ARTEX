import json
import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from api_surface_ingest import build_surface, normalize_api_path
from api_harness_synth import apply_repair_feedback, init_harness, parse_validation_feedback
from api_fuzz_brain import APIFuzzBrainEngine, canonical_ast_shape


class APIFuzzBrainPythonTests(unittest.TestCase):
    def test_openapi_ref_body_and_dependency_dag(self):
        doc = {
            "openapi": "3.0.3",
            "servers": [{"url": "https://api.example.com/v1"}],
            "components": {
                "schemas": {
                    "ItemCreate": {
                        "type": "object",
                        "required": ["name", "webhook_url"],
                        "properties": {
                            "name": {"type": "string"},
                            "webhook_url": {"type": "string", "format": "uri"},
                            "meta": {
                                "type": "object",
                                "properties": {"tier": {"type": "string", "enum": ["free", "pro"]}},
                            },
                        },
                    }
                }
            },
            "paths": {
                "/items": {
                    "post": {
                        "summary": "Create item",
                        "requestBody": {
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/ItemCreate"}}
                            }
                        },
                        "responses": {
                            "201": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {"id": {"type": "string"}},
                                        }
                                    }
                                }
                            }
                        },
                    }
                },
                "/items/{id}": {
                    "get": {"summary": "Get item", "parameters": [{"name": "id", "in": "path", "required": True}]},
                    "patch": {"summary": "Update item", "parameters": [{"name": "id", "in": "path", "required": True}]},
                },
            },
        }
        surf = build_surface(contract_doc=doc)
        self.assertEqual(surf["base_url"], "https://api.example.com/v1")
        self.assertEqual(surf["endpoint_count"], 3)
        self.assertTrue(any(e["producer_id"] == "POST:/items" and e["consumer_id"] == "GET:/items/{id}" for e in surf["dependency_edges"]))
        post_ep = next(e for e in surf["endpoints"] if e["id"] == "POST:/items")
        pnames = {p["name"] for p in post_ep["parameters"]}
        self.assertIn("name", pnames)
        self.assertIn("webhook_url", pnames)
        self.assertIn("meta.tier", pnames)
        self.assertIn("ssrf", surf["risk_summary"])

    def test_traffic_path_normalization_and_validation_repair(self):
        self.assertEqual(normalize_api_path("/api/v1/orders/550e8400-e29b-41d4-a716-446655440000"), "/api/v1/orders/{order_id}")
        surf = build_surface(
            traffic_records=[
                {"method": "POST", "url": "https://api.example.com/orders", "status": 422, "body": {"qty": 1}},
                {"method": "GET", "url": "https://api.example.com/orders/999", "status": 200},
            ]
        )
        harness = init_harness(surf, session_a="user_a", session_b="user_b")
        repaired = apply_repair_feedback(
            harness,
            [
                {
                    "endpoint_id": "POST:/orders",
                    "status": 422,
                    "headers": {},
                    "body_excerpt": json.dumps({
                        "detail": [
                            {"loc": ["body", "sku"], "msg": "field required"},
                            {"loc": ["body", "status"], "msg": "status must be one of [PENDING, PAID]"},
                        ]
                    }),
                },
                {"endpoint_id": "GET:/orders/{order_id}", "status": 200, "headers": {}, "body_excerpt": "{}"},
            ],
        )
        self.assertGreater(repaired["viability_score"], 0.0)
        post_target = next(t for t in repaired["targets"] if t["endpoint_id"] == "POST:/orders")
        self.assertEqual(post_target["body"]["sku"], "artex_valid_value")

        fb = parse_validation_feedback(415, {}, "Unsupported Media Type")
        self.assertEqual(fb["content_type"], "application/json")

    def test_canonical_ast_shape_normalizes_dynamic_keys_and_scrubs_echo(self):
        raw1 = json.dumps({
            "records": {"550e8400-e29b-41d4-a716-446655440000": {"error": "invalid ' OR '1'='1"}}
        })
        raw2 = json.dumps({
            "records": {"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee": {"error": "invalid {{7*7}}"}}
        })
        h1, keys1 = canonical_ast_shape(raw1, echoed=["' OR '1'='1"])
        h2, keys2 = canonical_ast_shape(raw2, echoed=["{{7*7}}"])
        self.assertEqual(h1, h2)
        self.assertIn("<uuid>", keys1)
        self.assertEqual(keys1, keys2)

    def test_brain_engine_dag_scheduling_and_seed_injection(self):
        surf = build_surface(
            base_url="http://127.0.0.1:8080",
            traffic_records=[
                {"method": "POST", "url": "http://127.0.0.1:8080/items", "status": 201, "body": {"title": "a"}},
                {"method": "GET", "url": "http://127.0.0.1:8080/items/1", "status": 200},
            ],
        )
        harness = init_harness(surf, session_a="user_a", session_b="user_b")
        eng = APIFuzzBrainEngine(harness, max_requests=50, plateau_sec=10)
        batch = eng.next_batch(4)
        self.assertTrue(len(batch) >= 1)
        first = batch[0]
        self.assertEqual(first["method"], "POST")
        eng.handle_result({
            "probe_id": first["probe_id"],
            "endpoint_id": first["endpoint_id"],
            "status": 201,
            "body_excerpt": '{"id":"42","owner":"alice"}',
            "extracted_vars": {"item_id": "42", "id": "42"},
            "owner_markers": ["alice", "42"],
        })
        nxt = eng.next_batch(8)
        self.assertTrue(any(p["is_bola_replay"] and "42" in p["path"] for p in nxt))

    def test_postman_yaml_wsdl_proto_ingestion_and_5_role_matrix(self):
        from api_surface_ingest import parse_contract_input
        postman = {
            "info": {"name": "Orders", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "item": [
                {
                    "name": "CreateOrder",
                    "request": {
                        "method": "POST",
                        "url": {"raw": "https://api.example.com/v2/orders?dry=0"},
                        "body": {"mode": "raw", "raw": '{"sku":"abc","qty":2}'},
                    },
                }
            ],
        }
        doc = parse_contract_input(json.dumps(postman))
        self.assertIsInstance(doc, dict)
        surf = build_surface(contract_doc=doc)
        self.assertTrue(any("/orders" in ep["path"] for ep in surf["endpoints"]))

        wsdl = (
            '<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" name="PaySvc">'
            '<service name="PaySvc"><port name="PayPort" binding="PayBind">'
            '<soap:address location="https://soap.example.com/pay"/>'
            '</port></service>'
            '<portType name="PayPT"><operation name="ChargeCard"/></portType>'
            '</definitions>'
        )
        wdoc = parse_contract_input(wsdl)
        self.assertEqual(wdoc.get("__raw_format"), "wsdl")
        wsurf = build_surface(contract_doc=wdoc)
        self.assertTrue(len(wsurf["endpoints"]) >= 1)

        proto = 'syntax = "proto3"; service AuthSvc { rpc Login(LoginReq) returns (LoginResp); }'
        pdoc = parse_contract_input(proto)
        self.assertEqual(pdoc.get("__raw_format"), "proto")
        psurf = build_surface(contract_doc=pdoc)
        self.assertTrue(any("AuthSvc/Login" in ep["path"] for ep in psurf["endpoints"]))

        # 5-role harness support
        harness = init_harness(
            surf,
            roles={"anon": {}, "user_a": {"Authorization": "Bearer A"}, "user_b": {"Authorization": "Bearer B"}, "admin": {"Authorization": "Bearer ADM"}},
        )
        eng = APIFuzzBrainEngine(harness, max_requests=40)
        batch = eng.next_batch(10)
        self.assertTrue(len(batch) >= 1)

    def test_handle_result_400_415_422_schema_repair_no_nameerror(self):
        harness = {
            "base_url": "https://api.example.com",
            "targets": [
                {"endpoint_id": "ep_repair", "method": "POST", "path": "/v1/orders", "body": {"qty": "1"}},
            ],
            "sessions": {"primary": "user_a", "roles": ["user_a"]},
        }
        eng = APIFuzzBrainEngine(harness, max_requests=30)
        eng.queue.clear()
        probe = {"probe_id": "p_415", "endpoint_id": "ep_repair", "method": "POST", "path": "/v1/orders", "session_role": "user_a"}
        eng.pending["p_415"] = probe
        eng.handle_result({
            "probe_id": "p_415",
            "status": 415,
            "headers": {"Content-Type": "application/json"},
            "body_excerpt": "Unsupported Media Type: expected application/xml; missing field currency",
        })
        self.assertGreater(len(eng.queue), 0)
        repaired_hints = {p.get("oracle_hint") for p in eng.queue}
        self.assertIn("adaptive_schema_repair", repaired_hints)

    def test_inject_seed_preserves_wire_protocol_and_template_fields(self):
        harness = {
            "base_url": "https://api.example.com",
            "targets": [],
            "sessions": {"primary": "user_a", "roles": ["user_a"]},
        }
        eng = APIFuzzBrainEngine(harness, max_requests=20)
        eng.handle_inject_seed({
            "method": "POST",
            "path": "/grpc.Auth/Check",
            "protocol": "grpc",
            "content_type": "application/grpc-web+proto",
            "raw_body_template": "__proto_binary__",
            "proto_fields": [{"number": 1, "name": "user_id", "type": "int64"}],
            "expected_response_keys": ["allowed", "role"],
        })
        batch = eng.next_batch(4)
        self.assertGreaterEqual(len(batch), 1)
        first = batch[0]
        self.assertEqual(first.get("protocol"), "grpc")
        self.assertEqual(first.get("raw_body_template"), "__proto_binary__")
        self.assertEqual(first.get("proto_fields"), [{"number": 1, "name": "user_id", "type": "int64"}])
        self.assertEqual(first.get("expected_response_keys"), ["allowed", "role"])
        self.assertEqual(first.get("headers", {}).get("Content-Type"), "application/grpc-web+proto")

    def test_unlimited_max_requests_zero_string_seed_and_grpc_graphql_probes(self):
        harness = {
            "base_url": "https://api.example.com",
            "targets": [
                {"endpoint_id": "POST:/graphql", "method": "POST", "path": "/graphql", "protocol": "graphql", "body": {"query": "mutation{updateRole}"}},
                {"endpoint_id": "POST:/pkg.Svc/Run", "method": "POST", "path": "/pkg.Svc/Run", "protocol": "grpc", "proto_fields": [{"name": "id", "field_num": 1, "wire_type": "varint"}]},
            ],
            "sessions": {"primary": "user_a", "roles": ["user_a", "anon"]},
        }
        eng = APIFuzzBrainEngine(harness, max_requests=0, plateau_sec=0)
        self.assertEqual(eng.max_requests, 0)
        self.assertEqual(eng.plateau_sec, 0)
        self.assertIsNone(eng.check_stagnation())
        eng.handle_inject_seed({"method": "POST", "path": "/raw", "body": "plain=text"})
        batch = eng.next_batch(50)
        hints = {p.get("oracle_hint") for p in batch}
        self.assertIn("graphql_batch_auth", hints)
        self.assertIn("graphql_alias_auth", hints)
        self.assertIn("graphql_mutation_auth", hints)
        self.assertIn("grpc_protobuf_length_prefixed", hints)

    def test_ingest_nested_proto_wsdl_html_rejection_and_get_dag(self):
        from api_surface_ingest import parse_contract_input, _pb_parse_fields
        html_doc = "<html><head><meta name='description' content='not wsdl'></head></html>"
        self.assertIsNone(parse_contract_input(html_doc))

        nested_proto = '''
        syntax = "proto3";
        package acme.v1;
        message Outer {
            message Inner { string token = 1; }
            oneof choice { string code = 2; }
            int64 id = 1;
        }
        service Svc {
            rpc Call(Outer) returns (Outer) { option deprecated = false; }
        }
        '''
        pdoc = parse_contract_input(nested_proto)
        self.assertEqual(pdoc.get("__raw_format"), "proto")
        psurf = build_surface(contract_doc=pdoc)
        self.assertTrue(any(ep["path"] == "/acme.v1.Svc/Call" for ep in psurf["endpoints"]))

        # Proto2 group wire types 3 & 4 followed by field 2 varint 42
        pb_group = bytes([(1 << 3) | 3, (1 << 3) | 0, 7, (1 << 3) | 4, (2 << 3) | 0, 42])
        parsed = _pb_parse_fields(pb_group)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[1], (2, 0, 42))

        # Traffic GET producer + JSON array body
        tsurf = build_surface(traffic_records=[
            {"method": "GET", "url": "https://api.example.com/users", "response_body": json.dumps([{"id": 10, "user_id": 10}])},
            {"method": "POST", "url": "https://api.example.com/users/{user_id}/notes", "body": [{"title": "a"}]},
        ])
        self.assertTrue(any(e["producer_id"] == "GET:/users" for e in tsurf["dependency_edges"]))

    def test_stagnation_escape_structural_probes_and_priority(self):
        harness = {
            "base_url": "https://api.example.com",
            "targets": [
                {
                    "endpoint_id": "POST:/v1/orders",
                    "method": "POST",
                    "path": "/v1/orders",
                    "body": {"item": "book", "qty": 1},
                    "parameters": [
                        {"name": "dry", "in": "query", "risks": []},
                        {"name": "item", "in": "json", "risks": []},
                    ],
                },
                {
                    "endpoint_id": "POST:/graphql",
                    "method": "POST",
                    "path": "/graphql",
                    "protocol": "graphql",
                    "body": {"query": "{__typename}"},
                },
            ],
            "sessions": {"primary": "user_a", "roles": ["user_a", "anon"]},
        }
        eng = APIFuzzBrainEngine(harness, max_requests=200, plateau_sec=1)
        batch = eng.next_batch(2)
        self.assertEqual(len(batch), 2)
        # Feed GraphQL introspection response so check_stagnation builds introspection-derived mutations
        eng.handle_result({
            "probe_id": batch[1]["probe_id"],
            "endpoint_id": "POST:/graphql",
            "status": 200,
            "body_excerpt": json.dumps({
                "data": {
                    "__schema": {
                        "queryType": {"name": "Query"},
                        "mutationType": {"name": "Mutation"},
                        "types": [
                            {
                                "name": "Mutation",
                                "fields": [
                                    {"name": "promoteUser", "args": [{"name": "role", "type": {"name": "String"}}]}
                                ],
                            }
                        ],
                    }
                }
            }),
        })
        eng.last_new_cov_ts -= 5.0
        stag = eng.check_stagnation()
        self.assertIsNotNone(stag)
        self.assertEqual(stag["event"], "STAGNATION_EVENT")
        self.assertGreater(stag["autonomous_escape_probes_queued"], 0)
        cats = stag["escape_categories"]
        self.assertGreater(cats["path_normalization"], 0)
        self.assertGreater(cats["http_method_override"], 0)
        self.assertGreater(cats["hpp"], 0)
        self.assertGreater(cats["graphql_introspection_mutation"], 0)
        self.assertGreater(cats["nested_schema_stress"], 0)

        escape_batch = eng.next_batch(40)
        escape_probes = [p for p in escape_batch if "waf_bypass" in p.get("oracle_hint", "") or "dag_escape" in p.get("oracle_hint", "")]
        self.assertGreater(len(escape_probes), 0)
        self.assertTrue(all(int(p.get("priority", 0)) >= 2 for p in escape_probes))
        self.assertTrue(any("promoteUser" in json.dumps(p.get("body", "")) for p in escape_probes))


if __name__ == "__main__":
    unittest.main()
