from sealwatch import report
from sealwatch.canon import path_to_b64


def test_report_escapes_hostile_filename_in_html():
    document = {
        "findings": [
            {
                "kind": "added",
                "path_b64": path_to_b64(b"<script>alert('x')</script>"),
                "tags": [],
                "severity": "low",
            }
        ],
        "ignored": {"count": 0, "rules": []},
        "unverified": [],
        "unstable": [],
    }

    rendered = report.render_html(document)

    assert "<script>" not in rendered
    assert "&lt;script&gt;" in rendered
    assert "<script>alert" not in rendered


def test_markdown_and_terminal_render_coverage_and_limits():
    document = {
        "findings": [],
        "ignored": {"count": 3, "rules": [{"kind": "prefix", "value": "cache/"}]},
        "unverified": [{"path_b64": path_to_b64(b"bad")}],
        "unstable": [],
    }

    markdown = report.render_markdown(document)
    terminal = report.render_terminal(document)

    assert "Ignored paths: 3" in markdown
    assert "tamper-evident, not tamper-proof" in markdown
    assert "Unverified paths: 1" in terminal


def test_json_renderer_is_canonical():
    assert report.render_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'
