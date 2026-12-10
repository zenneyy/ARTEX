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
        byte[] sample = "ARTEX_JAZZER_SAMPLE_PAYLOAD".getBytes();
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
                        val = "data.consumeInt()" if self.use_provider else "1"
                        cargs.append(val)
                    elif ctc in ("boolean", "Boolean"):
                        val = "data.consumeBoolean()" if self.use_provider else "true"
                        cargs.append(val)
                    else:
                        cargs.append("null")
                body_lines.append(f"{indent}{self.simple_class} target = new {self.simple_class}({', '.join(cargs)});")
            else:
                body_lines.append(f"{indent}{self.simple_class} target = null;")
                body_lines.append(f"{indent}try {{ target = {self.simple_class}.class.getDeclaredConstructor().newInstance(); }} catch (Throwable _ignored) {{")
                body_lines.append(f"{indent}    for (java.lang.reflect.Constructor<?> _c : {self.simple_class}.class.getDeclaredConstructors()) {{")
                body_lines.append(f"{indent}        try {{ _c.setAccessible(true); target = ({self.simple_class}) _c.newInstance(new Object[_c.getParameterCount()]); break; }} catch (Throwable _e2) {{}}")
                body_lines.append(f"{indent}    }}")
                body_lines.append(f"{indent}}}")
                body_lines.append(f"{indent}if (target == null) return;")
            target_var = "target"
        else:
            target_var = self.simple_class

        # 2. Parameter preparation
        call_args = []
        if self.use_provider:
            for idx, pt in enumerate(self.param_types):
                pt_clean = pt.strip()
                if "byte[]" in pt_clean:
                    body_lines.append(f"{indent}byte[] b_{idx} = data.consumeRemainingAsBytes();")
                    call_args.append(f"b_{idx}")
                elif "InputStream" in pt_clean:
                    body_lines.append(f"{indent}InputStream is_{idx} = new ByteArrayInputStream(data.consumeRemainingAsBytes());")
                    call_args.append(f"is_{idx}")
                elif "String" in pt_clean:
                    body_lines.append(f"{indent}String s_{idx} = data.consumeRemainingAsString();")
                    call_args.append(f"s_{idx}")
                elif pt_clean in ["int", "Integer"]:
                    body_lines.append(f"{indent}int i_{idx} = data.consumeInt();")
                    call_args.append(f"i_{idx}")
                elif pt_clean in ["boolean", "Boolean"]:
                    body_lines.append(f"{indent}boolean bool_{idx} = data.consumeBoolean();")
                    call_args.append(f"bool_{idx}")
                elif pt_clean in ["long", "Long"]:
                    body_lines.append(f"{indent}long l_{idx} = data.consumeLong();")
                    call_args.append(f"l_{idx}")
                elif "List" in pt_clean:
                    body_lines.append(f"{indent}java.util.List<String> list_{idx} = java.util.Collections.singletonList(data.consumeString(64));")
                    call_args.append(f"list_{idx}")
                elif "Map" in pt_clean:
                    body_lines.append(f"{indent}java.util.Map<String, String> map_{idx} = java.util.Collections.singletonMap(data.consumeString(16), data.consumeRemainingAsString());")
                    call_args.append(f"map_{idx}")
                else:
                    call_args.append("null")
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
                    body_lines.append(f"{indent}String s_{idx} = new String(input);")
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
