import base64
import json
import os
import threading
import urllib.error
import urllib.request

import pytest

from sealwatch import cli, dashboard


def _req(url: str, *, method: str = "GET", payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


@pytest.mark.skipif(os.name != "posix", reason="full sealwatch state integration requires Linux")
def test_dashboard_full_workflow_and_bundle(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "app.py").write_text("print('ok')")
    state = tmp_path / "state"
    anchor_file = tmp_path / "anchors.txt"

    server = dashboard.create_server(state, host="127.0.0.1", port=0)
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
            html = resp.read().decode("utf-8")
            assert resp.status == 200
            assert "SealWatch" in html

        status, uninit = _req(f"{base}/api/state")
        assert status == 200 and uninit["initialized"] is False

        status, init_res = _req(
            f"{base}/api/init",
            method="POST",
            payload={
                "root": str(site),
                "state_dir": str(state),
                "unattended": True,
                "anchors": [f"file:{anchor_file}"],
            },
        )
        assert status == 200 and init_res["exit_code"] == 0

        (site / "<script>alert(1)<script>.php").write_text("<?php echo 1;")
        status, scan_res = _req(f"{base}/api/scan", method="POST", payload={"state_dir": str(state)})
        assert status == 200 and scan_res["exit_code"] == 1

        status, snap = _req(f"{base}/api/state")
        assert status == 200 and snap["initialized"] is True
        assert snap["verify"]["ok"] is True
        assert len(snap["latest_findings"]["findings"]) == 1
        status, findings = _req(f"{base}/api/findings?seq=2")
        assert status == 200 and findings["seq"] == 2
        status, verified = _req(f"{base}/api/verify", method="POST", payload={"state_dir": str(state)})
        assert status == 200 and verified["ok"] is True

        status, acc = _req(
            f"{base}/api/accept",
            method="POST",
            payload={"state_dir": str(state), "seq": 2, "accept_all": True},
        )
        assert status == 200 and acc["exit_code"] == 0

        status, reconf = _req(
            f"{base}/api/reconfigure",
            method="POST",
            payload={
                "state_dir": str(state),
                "ignore_prefixes": [".git/"],
                "one_file_system": False,
                "anchor_destinations": [f"file:{tmp_path / 'replacement-anchors.txt'}"],
            },
        )
        assert status == 200 and reconf["exit_code"] == 0
        assert (tmp_path / "replacement-anchors.txt").exists()

        with urllib.request.urlopen(f"{base}/api/report?seq=2&format=html", timeout=5) as resp:
            rep_html = resp.read().decode("utf-8")
            assert "&lt;script&gt;alert(1)&lt;script&gt;.php" in rep_html
        for report_format in ("md", "json", "terminal"):
            with urllib.request.urlopen(
                f"{base}/api/report?seq=2&format={report_format}", timeout=5
            ) as resp:
                assert resp.status == 200 and resp.read()

        with urllib.request.urlopen(f"{base}/api/bundle", timeout=5) as resp:
            tar_bytes = resp.read()
        status, vbundle = _req(
            f"{base}/api/verify-bundle",
            method="POST",
            payload={
                "bundle_b64": base64.b64encode(tar_bytes).decode("ascii"),
                "expect_fingerprint": snap["key_fp"],
            },
        )
        assert status == 200 and vbundle["ok"] is True
    finally:
        server.shutdown()
        server.server_close()


def test_cli_dashboard_help():
    parser = cli.build_parser()
    args = parser.parse_args(["dashboard", "--port", "9000", "--no-browser"])
    assert args.command == "dashboard"
    assert args.port == 9000
    assert args.no_browser is True


def test_dashboard_rejects_non_loopback_bind():
    with pytest.raises(ValueError, match="loopback"):
        dashboard.create_server(host="0.0.0.0", port=0)


def test_dashboard_escapes_script_context_and_uses_nonce_csp(tmp_path):
    hostile_state = tmp_path / '</script><script>alert(1)</script>'
    server = dashboard.create_server(hostile_state, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        request = urllib.request.Request(url, headers={"Host": f"127.0.0.1:{server.server_address[1]}"})
        with urllib.request.urlopen(request, timeout=5) as response:
            html = response.read().decode("utf-8")
            csp = response.headers["Content-Security-Policy"]
        assert "__CSP_NONCE__" not in html
        assert "nonce=\"" in html
        assert "script-src 'self' 'nonce-" in csp
        assert "script-src 'self' 'unsafe-inline'" not in csp
        assert "</script><script>alert(1)</script>" not in html
    finally:
        server.shutdown()
        server.server_close()


def test_dashboard_rejects_dns_rebinding_host_and_cross_origin_post():
    server = dashboard.create_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{port}/api/state"
        request = urllib.request.Request(url, headers={"Host": f"attacker.example:{port}"})
        with pytest.raises(urllib.error.HTTPError) as host_error:
            urllib.request.urlopen(request, timeout=5)
        assert host_error.value.code == 403

        request = urllib.request.Request(
            url,
            data=b"{}",
            headers={"Content-Type": "application/json", "Origin": "http://attacker.example"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as origin_error:
            urllib.request.urlopen(request, timeout=5)
        assert origin_error.value.code == 403
    finally:
        server.shutdown()
        server.server_close()


def test_dashboard_returns_http_error_for_malformed_bundle():
    server = dashboard.create_server(host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/api/verify-bundle"
        request = urllib.request.Request(
            url,
            data=json.dumps({"bundle_b64": base64.b64encode(b"not a tar archive").decode()}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(request, timeout=5)
        assert error.value.code == 400
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.skipif(os.name != "posix", reason="state integration requires Linux")
def test_dashboard_keeps_corrupt_log_diagnosable(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    state = tmp_path / "state"
    assert cli.main(["init", str(site), "--state-dir", str(state), "--unattended"]) == 0
    (state / "log" / "sealwatch.log").write_bytes(b"{not valid json\n")
    server = dashboard.create_server(state, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, snapshot = _req(f"http://127.0.0.1:{server.server_address[1]}/api/state")
        assert status == 200
        assert snapshot["verify"]["ok"] is False
        assert snapshot["log_read_error"]
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.skipif(os.name != "posix", reason="state integration requires Linux permissions")
def test_dashboard_saves_notification_secrets_separately(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    state = tmp_path / "state"
    assert cli.main(["init", str(site), "--state-dir", str(state), "--unattended"]) == 0
    server = dashboard.create_server(state, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        status, saved = _req(
            f"{base}/api/configure-email",
            method="POST",
            payload={
                "state_dir": str(state), "host": "smtp.example.test", "port": 587,
                "sender": "sealwatch@example.test", "alert_to": "security@example.test",
                "username": "smtp-user", "password": "do-not-return-this", "implicit_tls": False,
            },
        )
        assert status == 200 and saved["saved"] is True
        assert "do-not-return-this" not in json.dumps(saved)
        assert (state / "secrets.toml").read_text().find("do-not-return-this") >= 0
        assert (state / "secrets.toml").stat().st_mode & 0o777 == 0o600
        status, snapshot = _req(f"{base}/api/state")
        assert status == 200
        assert snapshot["notification"]["password_set"] is True
        assert "do-not-return-this" not in json.dumps(snapshot["notification"])
    finally:
        server.shutdown()
        server.server_close()
