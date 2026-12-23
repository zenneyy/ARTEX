import importlib.util
import zipfile
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "android_dynamic_engine.py"
spec = importlib.util.spec_from_file_location("android_dynamic_engine", SCRIPT_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(mod)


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
