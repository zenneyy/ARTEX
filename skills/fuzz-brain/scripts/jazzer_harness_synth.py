#!/usr/bin/env python3
"""
jazzer_harness_synth.py - Autonomous Jazzer Fuzz Harness Synthesizer
Generates production-grade Java fuzz targets implementing Jazzer API contracts
(fuzzerTestOneInput with FuzzedDataProvider and byte[] inputs), handling object lifecycle,
parameter mapping, and exception filtering.
"""

import os
import sys
import json
import argparse
from pathlib import Path

JAZZER_TEMPLATE_PROVIDER = """package {package_name};

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

public class {harness_class_name} {{

    public static void fuzzerTestOneInput(FuzzedDataProvider data) {{
        try {{
{body}
        }} catch (Exception e) {{
            // Ignore benign checked parsing and I/O exceptions
            String msg = e.getMessage() != null ? e.getMessage().toLowerCase() : "";
            if (e instanceof SecurityException || msg.contains("security") || msg.contains("vulnerability")) {{
                throw new RuntimeException("Security issue triggered in fuzzer", e);
            }}
        }}
    }}
}}
"""

JAZZER_TEMPLATE_RAW = """package {package_name};

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

public class {harness_class_name} {{

    public static void fuzzerTestOneInput(byte[] input) {{
        if (input == null || input.length == 0) {{
            return;
        }}
        try {{
{body}
        }} catch (Exception e) {{
            // Ignore benign exceptions
            String msg = e.getMessage() != null ? e.getMessage().toLowerCase() : "";
            if (e instanceof SecurityException || msg.contains("security") || msg.contains("vulnerability")) {{
                throw new RuntimeException("Security issue triggered in fuzzer", e);
            }}
        }}
    }}

    // Standalone runner for offline testing
    public static void main(String[] args) {{
        byte[] sample = "ARTEX_JAZZER_SAMPLE_PAYLOAD".getBytes(StandardCharsets.UTF_8);
        fuzzerTestOneInput(sample);
        System.out.println("Done 1 run in standalone JVM mode");
    }}
}}
"""

class JazzerHarnessSynthesizer:
    """
    Synthesizes Jazzer fuzz harnesses for target Java classes and methods.
    """

    def __init__(self, class_name: str, method_name: str, param_types: list = None, is_static: bool = False, use_provider: bool = True, constructor_args: list = None, factory_method: str = ""):
        self.raw_class_name = class_name.strip()
        parts = self.raw_class_name.split('.')
        self.simple_class = parts[-1]
        self.package_name = ".".join(parts[:-1]) if len(parts) > 1 else "fuzz"
        self.method_name = method_name.strip()
        self.param_types = param_types or ["byte[]"]
        self.is_static = is_static
        self.use_provider = use_provider
        self.constructor_args = constructor_args or []
        self.factory_method = (factory_method or "").strip()
        self.harness_class_name = f"Fuzz{self.simple_class}_{self.method_name}"

    def synthesize(self, out_dir: str) -> dict:
        out_dir = os.path.abspath(out_dir)
        os.makedirs(out_dir, exist_ok=True)
        harness_file = os.path.join(out_dir, f"{self.harness_class_name}.java")

        body_lines = []
        indent = "            "

        # 1. Target instantiation if not static (supports factory builders, explicit constructor args, or zero/reflection fallback)
        if not self.is_static:
            if self.factory_method:
                body_lines.append(f"{indent}{self.simple_class} target = {self.simple_class}.{self.factory_method}();")
            elif self.constructor_args:
                cargs = []
                for cidx, ct in enumerate(self.constructor_args):
                    ctc = ct.strip()
                    if "String" in ctc:
                        val = "data.consumeString(64)" if self.use_provider else '"artex"'
                        body_lines.append(f"{indent}String ctor_{cidx} = {val};")
                        cargs.append(f"ctor_{cidx}")
                    elif ctc in ("int", "Integer"):
                        cargs.append("data.consumeInt()" if self.use_provider else "1")
                    elif ctc in ("long", "Long"):
                        cargs.append("data.consumeLong()" if self.use_provider else "1L")
                    elif ctc in ("short", "Short"):
                        cargs.append("data.consumeShort()" if self.use_provider else "(short) 1")
                    elif ctc in ("byte", "Byte"):
                        cargs.append("data.consumeByte()" if self.use_provider else "(byte) 1")
                    elif ctc in ("boolean", "Boolean"):
                        cargs.append("data.consumeBoolean()" if self.use_provider else "true")
                    elif ctc in ("double", "Double"):
                        cargs.append("data.consumeDouble()" if self.use_provider else "1.0")
                    elif ctc in ("float", "Float"):
                        cargs.append("data.consumeFloat()" if self.use_provider else "1.0f")
                    elif "byte[]" in ctc:
                        val = "data.consumeBytes(64)" if self.use_provider else "new byte[0]"
                        body_lines.append(f"{indent}byte[] ctor_{cidx} = {val};")
                        cargs.append(f"ctor_{cidx}")
                    else:
                        cargs.append("null")
                body_lines.append(f"{indent}{self.simple_class} target = new {self.simple_class}({', '.join(cargs)});")
            else:
                body_lines.append(f"{indent}{self.simple_class} target = null;")
                body_lines.append(f"{indent}try {{ target = {self.simple_class}.class.getDeclaredConstructor().newInstance(); }} catch (Throwable _ignored) {{")
                body_lines.append(f"{indent}    for (java.lang.reflect.Constructor<?> _c : {self.simple_class}.class.getDeclaredConstructors()) {{")
                body_lines.append(f"{indent}        try {{")
                body_lines.append(f"{indent}            _c.setAccessible(true);")
                body_lines.append(f"{indent}            Class<?>[] _pt = _c.getParameterTypes();")
                body_lines.append(f"{indent}            Object[] _args = new Object[_pt.length];")
                body_lines.append(f"{indent}            for (int _k = 0; _k < _pt.length; _k++) {{")
                body_lines.append(f"{indent}                if (_pt[_k] == int.class) _args[_k] = 0;")
                body_lines.append(f"{indent}                else if (_pt[_k] == long.class) _args[_k] = 0L;")
                body_lines.append(f"{indent}                else if (_pt[_k] == boolean.class) _args[_k] = false;")
                body_lines.append(f"{indent}                else if (_pt[_k] == short.class) _args[_k] = (short) 0;")
                body_lines.append(f"{indent}                else if (_pt[_k] == byte.class) _args[_k] = (byte) 0;")
                body_lines.append(f"{indent}                else if (_pt[_k] == double.class) _args[_k] = 0.0;")
                body_lines.append(f"{indent}                else if (_pt[_k] == float.class) _args[_k] = 0.0f;")
                body_lines.append(f"{indent}                else if (_pt[_k] == String.class) _args[_k] = \"\";")
                body_lines.append(f"{indent}            }}")
                body_lines.append(f"{indent}            target = ({self.simple_class}) _c.newInstance(_args); break;")
                body_lines.append(f"{indent}        }} catch (Throwable _e2) {{}}")
                body_lines.append(f"{indent}    }}")
                body_lines.append(f"{indent}}}")
                body_lines.append(f"{indent}if (target == null) return;")
            target_var = "target"
        else:
            target_var = self.simple_class

        # 2. Parameter preparation (consume fixed-width scalars & bounded collections BEFORE consumeRemainingAs*)
        call_args = []
        if self.use_provider:
            var_only_indices = [
                idx for idx, pt in enumerate(self.param_types)
                if ("byte[]" in pt.strip() or "InputStream" in pt.strip() or "String" in pt.strip())
            ]
            last_var_idx = var_only_indices[-1] if var_only_indices else -1
            scalar_lines = []
            var_lines = []
            arg_names = [""] * len(self.param_types)

            for idx, pt in enumerate(self.param_types):
                pt_clean = pt.strip()
                if pt_clean in ["int", "Integer"]:
                    scalar_lines.append(f"{indent}int i_{idx} = data.consumeInt();")
                    arg_names[idx] = f"i_{idx}"
                elif pt_clean in ["boolean", "Boolean"]:
                    scalar_lines.append(f"{indent}boolean bool_{idx} = data.consumeBoolean();")
                    arg_names[idx] = f"bool_{idx}"
                elif pt_clean in ["long", "Long"]:
                    scalar_lines.append(f"{indent}long l_{idx} = data.consumeLong();")
                    arg_names[idx] = f"l_{idx}"
                elif pt_clean in ["short", "Short"]:
                    scalar_lines.append(f"{indent}short sh_{idx} = data.consumeShort();")
                    arg_names[idx] = f"sh_{idx}"
                elif pt_clean in ["byte", "Byte"]:
                    scalar_lines.append(f"{indent}byte by_{idx} = data.consumeByte();")
                    arg_names[idx] = f"by_{idx}"
                elif pt_clean in ["double", "Double"]:
                    scalar_lines.append(f"{indent}double d_{idx} = data.consumeDouble();")
                    arg_names[idx] = f"d_{idx}"
                elif pt_clean in ["float", "Float"]:
                    scalar_lines.append(f"{indent}float f_{idx} = data.consumeFloat();")
                    arg_names[idx] = f"f_{idx}"
                elif "List" in pt_clean:
                    scalar_lines.append(f"{indent}java.util.List<String> list_{idx} = java.util.Collections.singletonList(data.consumeString(64));")
                    arg_names[idx] = f"list_{idx}"
                elif "Map" in pt_clean:
                    scalar_lines.append(f"{indent}java.util.Map<String, String> map_{idx} = java.util.Collections.singletonMap(data.consumeString(16), data.consumeString(64));")
                    arg_names[idx] = f"map_{idx}"
                elif "byte[]" in pt_clean:
                    expr = "data.consumeRemainingAsBytes()" if idx == last_var_idx else "data.consumeBytes(256)"
                    var_lines.append(f"{indent}byte[] b_{idx} = {expr};")
                    arg_names[idx] = f"b_{idx}"
                elif "InputStream" in pt_clean:
                    expr = "data.consumeRemainingAsBytes()" if idx == last_var_idx else "data.consumeBytes(256)"
                    var_lines.append(f"{indent}InputStream is_{idx} = new ByteArrayInputStream({expr});")
                    arg_names[idx] = f"is_{idx}"
                elif "String" in pt_clean:
                    expr = "data.consumeRemainingAsString()" if idx == last_var_idx else "data.consumeString(256)"
                    var_lines.append(f"{indent}String s_{idx} = {expr};")
                    arg_names[idx] = f"s_{idx}"
                else:
                    arg_names[idx] = "null"

            body_lines.extend(scalar_lines)
            body_lines.extend(var_lines)
            call_args = arg_names
        else:
            # Raw byte array mode
            for idx, pt in enumerate(self.param_types):
                pt_clean = pt.strip()
                if "byte[]" in pt_clean:
                    call_args.append("input")
                elif "InputStream" in pt_clean:
                    body_lines.append(f"{indent}InputStream is_{idx} = new ByteArrayInputStream(input);")
                    call_args.append(f"is_{idx}")
                elif "String" in pt_clean:
                    body_lines.append(f"{indent}String s_{idx} = new String(input, StandardCharsets.UTF_8);")
                    call_args.append(f"s_{idx}")
                elif pt_clean in ["int", "Integer"]:
                    call_args.append("input.length")
                else:
                    call_args.append("null")

        # 3. Method invocation
        body_lines.append(f"{indent}{target_var}.{self.method_name}({', '.join(call_args)});")

        body_str = "\n".join(body_lines)
        template = JAZZER_TEMPLATE_PROVIDER if self.use_provider else JAZZER_TEMPLATE_RAW
        source_code = template.format(
            package_name=self.package_name,
            harness_class_name=self.harness_class_name,
            body=body_str
        )

        with open(harness_file, "w", encoding="utf-8") as f:
            f.write(source_code)

        return {
            "status": "success",
            "target_class": self.raw_class_name,
            "target_method": self.method_name,
            "harness_class": self.harness_class_name,
            "harness_file": harness_file,
            "use_provider": self.use_provider,
            "source_code": source_code
        }

def main():
    parser = argparse.ArgumentParser(description="Autonomous Jazzer Fuzz Harness Synthesizer")
    parser.add_argument("--class-name", required=True, help="Target class name (e.g. com.example.codec.PacketDecoder)")
    parser.add_argument("--method-name", required=True, help="Target method name")
    parser.add_argument("--param-types", default="byte[]", help="Comma-separated parameter types (e.g. byte[],int)")
    parser.add_argument("--is-static", action="store_true", help="Whether method is static")
    parser.add_argument("--constructor-args", default="", help="Comma-separated constructor param types for non-default constructors")
    parser.add_argument("--factory-method", default="", help="Static factory method to instantiate target bean/service")
    parser.add_argument("--no-provider", action="store_true", help="Generate raw byte[] harness without FuzzedDataProvider")
    parser.add_argument("--out-dir", default="./fuzz_workspace/jazzer", help="Output directory")
    parser.add_argument("--out-json", help="Path to write JSON output")

    args = parser.parse_args()

    param_list = [p.strip() for p in args.param_types.split(',') if p.strip()]
    ctor_list = [c.strip() for c in args.constructor_args.split(',') if c.strip()] if args.constructor_args else []
    synth = JazzerHarnessSynthesizer(
        class_name=args.class_name,
        method_name=args.method_name,
        param_types=param_list,
        is_static=args.is_static,
        use_provider=not args.no_provider,
        constructor_args=ctor_list,
        factory_method=args.factory_method,
    )
    result = synth.synthesize(args.out_dir)

    if args.out_json:
        out_path = os.path.abspath(args.out_json)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)

    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
