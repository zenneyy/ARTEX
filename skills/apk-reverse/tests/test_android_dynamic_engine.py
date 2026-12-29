import importlib.util
import json
import subprocess
import sys
import zipfile
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "android_dynamic_engine.py"
spec = importlib.util.spec_from_file_location("android_dynamic_engine", SCRIPT_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(mod)

PIPELINE_PATH = Path(__file__).resolve().parents[1] / "scripts" / "apk_attack_pipeline.py"
pspec = importlib.util.spec_from_file_location("apk_attack_pipeline", PIPELINE_PATH)
pmod = importlib.util.module_from_spec(pspec)
assert pspec and pspec.loader
pspec.loader.exec_module(pmod)


def test_fingerprint_apk_detects_flutter_and_abis(tmp_path: Path):
    apk = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("classes.dex", b"dex\n035\x00")
        zf.writestr("classes2.dex", b"dex\n035\x00")
        zf.writestr("lib/arm64-v8a/libflutter.so", b"\x7fELF")
        zf.writestr("lib/x86_64/libflutter.so", b"\x7fELF")
        zf.writestr("res/xml/network_security_config.xml", b"<network-security-config/>")
    fp = mod.fingerprint_apk_artifact(str(apk))
    assert fp["framework"] == "flutter"
    assert fp["dex_count"] == 2
    assert fp["abis"] == ["arm64-v8a", "x86_64"]
    assert fp["has_network_security_config"] is True


def test_synthesize_component_audit_plan_modes_and_validation():
    comps = [
        {"kind": "activity", "name": ".AdminWebViewActivity"},
        {"kind": "provider", "authorities": "com.demo.app.files"},
        {"kind": "service", "name": ".SyncService"},
        {"kind": "activity", "name": ".Bad;rm -rf /"},
    ]
    dls = ["demo://callback", "bad://x;whoami"]

    non_dest = mod.synthesize_component_audit_plan("com.demo.app", comps, dls, mode="non_destructive")
    kinds_non = [x["kind"] for x in non_dest]
    assert "activity" in kinds_non
    assert "provider" in kinds_non
    assert "deeplink" in kinds_non
    assert "service" not in kinds_non
    assert all("rm" not in x["target"] and "whoami" not in x["target"] for x in non_dest)

    max_dest = mod.synthesize_component_audit_plan("com.demo.app", comps, dls, mode="maximum_destructive")
    kinds_max = [x["kind"] for x in max_dest]
    assert "service" in kinds_max
    assert "provider_sqli" in kinds_max
    assert "provider_traversal" in kinds_max
    assert any("--projection" in " ".join(x["adb_args"]) for x in max_dest if x["kind"] == "provider_sqli")
    assert any("..%2f" in " ".join(x["adb_args"]).lower() for x in max_dest if x["kind"] == "provider_traversal")
    assert len(mod.synthesize_component_audit_plan("com.demo.app", [{"kind": "activity", "name": f".Act{i}"} for i in range(40)], [], mode="non_destructive")) >= 25
    assert len(mod.synthesize_component_audit_plan("com.demo.app", [{"kind": "activity", "name": f".Act{i}"} for i in range(50)], [], mode="maximum_destructive")) >= 45


def test_parse_logcat_diagnostics_masks_secrets_and_detects_native_crash():
    raw = """
    12-21 15:01:02.111 I/OkHttp: Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123
    12-21 15:01:03.222 F/DEBUG: Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR)
    12-21 15:01:03.223 F/DEBUG: backtrace: #00 pc 00001234 /data/app/lib/arm64/libnativeparser.so
    """
    diag = mod.parse_logcat_diagnostics(raw)
    assert len(diag["secret_leak_indicators"]) == 1
    assert "signature123" not in diag["secret_leak_indicators"][0]
    assert "***(" in diag["secret_leak_indicators"][0]
    assert diag["crash_native_libs"] == ["libnativeparser.so"]


def test_parse_uiautomator_nodes_and_snapshots():
    xml_dump = """
    <hierarchy rotation="0">
      <node class="android.widget.Button" text="Sign In" resource-id="com.demo:id/btn_login" clickable="true" bounds="[100,200][500,320]" />
      <node class="android.widget.EditText" text="" content-desc="Email" clickable="false" bounds="[100,50][500,150]" />
    </hierarchy>
    """
    nodes = mod.parse_uiautomator_nodes(xml_dump)
    assert len(nodes) == 2
    assert nodes[0]["cx"] == 300 and nodes[0]["cy"] == 260 and nodes[0]["clickable"] is True
    assert nodes[1]["editable"] is True

    snaps = mod.parse_snapshot_list("List of snapshots present on all disks:\nID TAG VM SIZE DATE\n1 clean_rooted_base 120M 2026-12-21\nOK\n")
    assert snaps == ["clean_rooted_base"]


def test_action_status_physical_vs_avd(monkeypatch):
    def fake_adb_physical(args, timeout=15):
        joined = " ".join(args)
        if "get-state" in joined:
            return 0, "device"
        if "ro.kernel.qemu" in joined:
            return 0, ""
        if "ro.product.model" in joined:
            return 0, "Pixel 7"
        if "ro.product.cpu.abilist" in joined:
            return 0, "arm64-v8a"
        if "su -c id" in joined:
            return 0, "uid=0(root)"
        if "com.android.vending" in joined:
            return 0, "package:/product/priv-app/Phonesky/Phonesky.apk"
        if "emu avd snapshot" in joined:
            raise AssertionError("emu snapshot command must NOT run on physical device")
        return 0, ""

    monkeypatch.setenv("ANDROID_SERIAL", "192.168.1.50:5555")
    monkeypatch.setattr(mod, "_run_adb", fake_adb_physical)
    st = mod.action_status()
    assert st["adb_connected"] is True
    assert st["is_emulator"] is False
    assert st["device_kind"] == "physical"
    assert st["snapshots_supported"] is False
    assert st["root_ok"] is True
    assert st["snapshots"] == []


def test_apk_attack_pipeline_deep_links_implicit_exports_and_jni(tmp_path: Path):
    apk = tmp_path / "app.apk"
    manifest_xml = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.demo.victim" android:versionCode="42" android:versionName="4.2.0">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />
  <application android:debuggable="true">
    <activity android:name=".ImplicitDeepLinkActivity">
      <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="demoapp" android:host="oauth" android:pathPrefix="/callback" />
      </intent-filter>
    </activity>
    <activity android:name=".InternalActivity" android:exported="false">
      <intent-filter><action android:name="com.demo.INTERNAL" /></intent-filter>
    </activity>
    <provider android:name=".LeakProvider" android:authorities="com.demo.victim.provider" android:exported="true" />
  </application>
</manifest>"""
    fake_so = b"\x7fELF" + b"\x00Java_com_demo_victim_Crypto_decrypt__Ljava_lang_String_2_3BI\x00"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest_xml.encode("utf-8"))
        zf.writestr("lib/arm64-v8a/libcrypto_jni.so", fake_so)

    out_dir = tmp_path / "audit_out"
    res = pmod.audit_apk(str(apk), str(out_dir))
    assert res["status"] == "completed"
    assert res["package_name"] == "com.demo.victim"
    assert "demoapp://oauth/callback" in res["deep_links"]
    comp_names = {c.get("name") or c.get("authorities") for c in res["exported_components"]}
    assert "com.demo.victim.ImplicitDeepLinkActivity" in comp_names
    assert "com.demo.victim.InternalActivity" not in comp_names
    assert "com.demo.victim.provider" in comp_names

    assert len(res["jni_binaries"]) == 1
    jb = res["jni_binaries"][0]
    assert jb["has_jni_exports"] is True
    assert jb["jni_signatures"]["Java_com_demo_victim_Crypto_decrypt__Ljava_lang_String_2_3BI"] == "SBI"
    harness_txt = Path(jb["jni_fuzz_harness"]).read_text(encoding="utf-8")
    assert "Signature-Aware JNI Harness" in harness_txt
    assert '"SBI"' in harness_txt

    # Verify Frida hook retains NativeCallback handles and spoofs /proc/self/{maps,status}
    assert "_retainedCallbacks" in pmod.UNIVERSAL_FRIDA_HOOK
    assert "_retainCb(new NativeCallback" in pmod.UNIVERSAL_FRIDA_HOOK
    assert "TracerPid" in pmod.UNIVERSAL_FRIDA_HOOK
    assert "proc_read_" in pmod.UNIVERSAL_FRIDA_HOOK


def test_dynamic_engine_su_quoting_ui_cleanup_and_proxy_reverse(monkeypatch, tmp_path: Path):
    calls: list[list[str]] = []

    def fake_adb(args, timeout=15):
        calls.append(list(args))
        if args == ["get-state"]:
            return 0, "device"
        if args[:2] == ["shell", "getprop"] and args[2] == "ro.kernel.qemu":
            return 0, "1"
        if "su -c id" in " ".join(args):
            return 0, "uid=0(root)"
        if args[:2] == ["shell", "su -c"] or (len(args) >= 2 and args[0] == "shell" and args[1].startswith("su -c ")):
            if "find " in args[1]:
                return 0, "/data/data/com.demo.app/shared_prefs/a'b.xml"
            if "head -c" in args[1]:
                return 0, "api_key=supersecret123456"
        if args[:3] == ["shell", "uiautomator", "dump"]:
            return 1, "ERROR: could not get idle state"
        return 0, ""

    monkeypatch.setattr(mod, "_run_adb", fake_adb)
    res = mod.action_dynamic_audit(
        apk_path="",
        package="com.demo.app",
        out_dir=str(tmp_path / "dyn"),
        mode="non_destructive",
        install_apk=False,
        crawl_steps=2,
    )
    assert res["status"] == "completed"
    # Stale /sdcard/artex_ui.xml must be removed before and after dump
    rm_calls = [c for c in calls if c == ["shell", "rm", "-f", "/sdcard/artex_ui.xml"]]
    assert len(rm_calls) >= 2
    # Must not read /sdcard/artex_ui.xml when dump failed
    assert not any(c == ["shell", "cat", "/sdcard/artex_ui.xml"] for c in calls)
    # Nested su -c quoting must safely round-trip single quotes through outer adb shell + inner su -c
    head_calls = [c[1] for c in calls if len(c) >= 2 and c[0] == "shell" and "head -c 16384" in c[1]]
    assert len(head_calls) == 1
    import shlex
    outer_tokens = shlex.split(head_calls[0])
    assert outer_tokens[:2] == ["su", "-c"]
    assert "/data/data/com.demo.app/shared_prefs/a'b.xml" in shlex.split(outer_tokens[2])
    assert len(res["storage_secret_hits"]) == 1

    # Conditional adb reverse: skipped for non-loopback proxy_addr
    calls.clear()
    monkeypatch.setattr(sys, "argv", [
        "android_dynamic_engine.py", "--action", "configure_proxy",
        "--proxy-addr", "192.168.1.55:8080", "--proxy-port", "8080",
    ])
    mod.main()
    assert not any(c[0] == "reverse" for c in calls)
    assert any(c == ["shell", "settings", "put", "global", "http_proxy", "192.168.1.55:8080"] for c in calls)
