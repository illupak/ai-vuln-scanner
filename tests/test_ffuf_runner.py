"""Tests for src.ffuf_runner (subprocess mocked, no real ffuf needed)."""
import json
import subprocess

import pytest

from src.ffuf_runner import (
    FfufError,
    FfufHit,
    FfufOptions,
    auth_extra_args,
    filter_wildcard_hits,
    collect_wildcard_signatures,
    hits_to_urls,
    probe_wildcard_signature,
    probe_wildcard_word_count,
    run_ffuf,
)

SAMPLE_RESULTS = [
    {
        "input": {"FUZZ": "admin"},
        "position": 1,
        "status": 200,
        "length": 1234,
        "words": 89,
        "lines": 12,
        "content-type": "text/html",
        "redirectlocation": "",
        "duration": 12345,
    },
    {
        "input": {"FUZZ": "login"},
        "position": 2,
        "status": 302,
        "length": 0,
        "words": 0,
        "lines": 0,
        "content-type": "text/html",
        "redirectlocation": "/admin",
        "duration": 5432,
    },
    {
        "input": {"FUZZ": "api"},
        "position": 3,
        "status": 200,
        "length": 55,
        "words": 9,
        "lines": 2,
        "content-type": "application/json",
        "redirectlocation": "",
        "duration": 1111,
    },
]


def _fake_ffuf(monkeypatch, tmp_path, results=None, returncode=0, stderr=""):
    """Install a fake ffuf: writes results JSON to the -o path given in argv."""

    def fake_run(cmd, capture_output, text, timeout, check):  # noqa: ARG001
        out_idx = cmd.index("-o") + 1
        out_path = cmd[out_idx]
        payload = {"commandline": " ".join(cmd), "time": "2026-01-01", "results": results or []}
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        return subprocess.CompletedProcess(cmd, returncode, stdout="", stderr=stderr)

    monkeypatch.setattr(subprocess, "run", fake_run)
    return tmp_path / "wl.txt"


def test_parses_hits(monkeypatch, tmp_path):
    wl = _fake_ffuf(monkeypatch, tmp_path, SAMPLE_RESULTS)
    wl.write_text("admin\nlogin\napi\n")
    hits = run_ffuf("http://target.test/", wl)
    assert len(hits) == 3
    admin = hits[0]
    assert isinstance(admin, FfufHit)
    assert admin.url == "http://target.test/admin"
    assert admin.fuzz_value == "admin"
    assert admin.status == 200
    assert admin.length == 1234
    assert admin.content_type == "text/html"
    assert hits[1].redirect_location == "/admin"
    assert hits[2].content_type == "application/json"


def test_fuzz_marker_in_url_is_respected(monkeypatch, tmp_path):
    wl = _fake_ffuf(monkeypatch, tmp_path, SAMPLE_RESULTS[:1])
    wl.write_text("admin\n")
    hits = run_ffuf("http://target.test/api/v1/FUZZ", wl)
    assert hits[0].url == "http://target.test/api/v1/admin"


def test_hits_to_urls_dedupes(monkeypatch, tmp_path):
    wl = _fake_ffuf(
        monkeypatch, tmp_path,
        [SAMPLE_RESULTS[0], {**SAMPLE_RESULTS[0], "position": 99}],
    )
    wl.write_text("admin\n")
    hits = run_ffuf("http://target.test/", wl)
    assert hits_to_urls(hits) == ["http://target.test/admin"]


def test_empty_results(monkeypatch, tmp_path):
    wl = _fake_ffuf(monkeypatch, tmp_path, [])
    wl.write_text("a\nb\n")
    assert run_ffuf("http://target.test/", wl) == []


def test_missing_wordlist(monkeypatch, tmp_path):
    _fake_ffuf(monkeypatch, tmp_path, [])
    with pytest.raises(FfufError, match="wordlist not found"):
        run_ffuf("http://target.test/", tmp_path / "nope.txt")


def test_missing_binary_raises(monkeypatch, tmp_path):
    wl = tmp_path / "wl.txt"
    wl.write_text("a\n")
    with pytest.raises(FfufError, match="not found on PATH"):
        run_ffuf("http://target.test/", wl, binary="ffuf-definitely-missing")


def test_no_output_file_raises(monkeypatch, tmp_path):
    def fake_run(cmd, capture_output, text, timeout, check):  # noqa: ARG001
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="boom")

    monkeypatch.setattr(subprocess, "run", fake_run)
    wl = tmp_path / "wl.txt"
    wl.write_text("a\n")
    with pytest.raises(FfufError, match="no output file or empty"):
        run_ffuf("http://target.test/", wl)


def test_timeout_raises(monkeypatch, tmp_path):
    def fake_run(cmd, capture_output, text, timeout, check):  # noqa: ARG001
        raise subprocess.TimeoutExpired(cmd, timeout)

    monkeypatch.setattr(subprocess, "run", fake_run)
    wl = tmp_path / "wl.txt"
    wl.write_text("a\n")
    with pytest.raises(FfufError, match="timed out"):
        run_ffuf("http://target.test/", wl, options=FfufOptions(timeout_seconds=5))


def test_invalid_json_raises(monkeypatch, tmp_path):
    def fake_run(cmd, capture_output, text, timeout, check):  # noqa: ARG001
        with open(cmd[cmd.index("-o") + 1], "w", encoding="utf-8") as f:
            f.write("{not json")
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    wl = tmp_path / "wl.txt"
    wl.write_text("a\n")
    with pytest.raises(FfufError, match="could not parse"):
        run_ffuf("http://target.test/", wl)


def test_extra_args_passed_through(monkeypatch, tmp_path):
    seen: dict = {}

    def fake_run(cmd, capture_output, text, timeout, check):  # noqa: ARG001
        seen["cmd"] = cmd
        with open(cmd[cmd.index("-o") + 1], "w", encoding="utf-8") as f:
            json.dump({"results": []}, f)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    wl = tmp_path / "wl.txt"
    wl.write_text("a\n")
    run_ffuf(
        "http://target.test/",
        wl,
        options=FfufOptions(extra_args=["-H", "Cookie: sess=1"]),
    )
    assert "-H" in seen["cmd"] and "Cookie: sess=1" in seen["cmd"]
    assert "-u" in seen["cmd"]
    assert "FUZZ" in seen["cmd"][seen["cmd"].index("-u") + 1]


def test_delay_ms_converted_to_seconds(monkeypatch, tmp_path):
    "'-p' is ffuf seconds (float); the knob is ms -> must convert."
    seen: dict = {}

    def fake_run(cmd, capture_output, text, timeout, check):  # noqa: ARG001
        seen["cmd"] = cmd
        with open(cmd[cmd.index("-o") + 1], "w", encoding="utf-8") as f:
            json.dump({"results": []}, f)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    wl = tmp_path / "wl.txt"
    wl.write_text("a\n")
    run_ffuf("http://target.test/", wl, options=FfufOptions(delay_ms=75))
    assert "-p" in seen["cmd"]
    assert seen["cmd"][seen["cmd"].index("-p") + 1] == "0.075"


# --- SPA / catch-all wildcard suppression ---

def _hit(fuzz, status, length):
    return {
        "input": {"FUZZ": fuzz},
        "position": 1,
        "status": status,
        "length": length,
        "words": 1,
        "lines": 1,
        "content-type": "text/html",
        "redirectlocation": "",
        "duration": 0,
    }


def test_run_ffuf_applies_mc_default_and_fw_filter(monkeypatch, tmp_path):
    """Wildcard-filtered runs must carry -mc 200-399 and an -fw word filter."""
    seen: dict = {}

    def fake_run(cmd, capture_output, text, timeout, check):  # noqa: ARG001
        seen["cmds"] = seen.get("cmds", []) + [cmd]
        with open(cmd[cmd.index("-o") + 1], "w", encoding="utf-8") as f:
            # Return the probes' hits so the word-count probe sees results.
            json.dump({"results": [{"input": {"FUZZ": "zzzz"}, "status": 200,
                                    "length": 9903, "words": 486, "lines": 1,
                                    "content-type": "text/html",
                                    "redirectlocation": "", "duration": 0}]}, f)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    wl = tmp_path / "wl.txt"
    wl.write_text("admin\napi\n")
    run_ffuf(
        "http://target.test/",
        wl,
        options=FfufOptions(wildcard_filter=True, match_status="200-399"),
    )
    # The first subprocess run is the word-count probe; the last is ffuf.
    main_cmd = seen["cmds"][-1]
    # -mc 200-399 present on the real command
    assert "-mc" in main_cmd
    assert main_cmd[main_cmd.index("-mc") + 1] == "200-399"
    # -fw is derived from ffuf's OWN word count (486), not Python split()
    assert "-fw" in main_cmd
    assert main_cmd[main_cmd.index("-fw") + 1] == "486"


def test_probe_wildcard_word_count_gets_ffuf_lexer_value(monkeypatch, tmp_path):
    """Word count must match ffuf's lexer (486), not body.split() (413)."""
    seen: dict = {}

    def fake_run(cmd, capture_output, text, timeout, check):  # noqa: ARG001
        seen["cmd"] = cmd
        with open(cmd[cmd.index("-o") + 1], "w", encoding="utf-8") as f:
            json.dump({"results": [{"fuzz": "x", "status": 200, "length": 9903,
                                  "words": 486, "lines": 413, "content-type": "",
                                  "redirectlocation": "", "duration": 0},
                                 {"fuzz": "y", "status": 200, "length": 9903,
                                  "words": 486, "lines": 413, "content-type": "",
                                  "redirectlocation": "", "duration": 0}]}, f)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr("src.ffuf_runner._find_binary", lambda b: str(tmp_path / "ffuf"))
    wl = tmp_path / "wl.txt"
    wl.write_text("x\ny\n")
    assert probe_wildcard_word_count("http://target.test/", binary=str(wl)) == 486


def test_probe_wildcard_word_count_empty_returns_none(monkeypatch, tmp_path):
    def fake_run(cmd, capture_output, text, timeout, check):  # noqa: ARG001
        with open(cmd[cmd.index("-o") + 1], "w", encoding="utf-8") as f:
            json.dump({"results": []}, f)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr("src.ffuf_runner._find_binary", lambda b: str(tmp_path / "ffuf"))
    wl = tmp_path / "wl.txt"
    wl.write_text("a\n")
    assert probe_wildcard_word_count("http://127.0.0.1:3000/", binary=str(wl)) is None


def test_filter_wildcard_hits_drops_shell_keeps_reals():
    shell = FfufHit(url="http://x/zz", fuzz_value="zz", status=200, length=9903,
                    words=1, lines=1, content_type="text/html")
    real = FfufHit(url="http://x/api", fuzz_value="api", status=200, length=921,
                   words=1, lines=1, content_type="application/json")
    out = filter_wildcard_hits([shell, real], (200, 9903))
    assert out == [real]


def test_filter_wildcard_hits_none_signature_passthrough():
    hits = [FfufHit(url="http://x/a", fuzz_value="a", status=200, length=1,
                    words=1, lines=1, content_type="text/html")]
    assert filter_wildcard_hits(hits, None) == hits


def test_filter_wildcard_hits_set_signature_drops_any_member():
    shell200 = FfufHit(url="http://x/zz", fuzz_value="zz", status=200, length=9903,
                       words=1, lines=1, content_type="text/html")
    shell500 = FfufHit(url="http://x/broken", fuzz_value="broken", status=500, length=3032,
                       words=1, lines=1, content_type="text/html")
    real = FfufHit(url="http://x/api", fuzz_value="api", status=200, length=921,
                   words=1, lines=1, content_type="application/json")
    sigset = frozenset({(200, 9903), (500, 3032)})
    out = filter_wildcard_hits([shell200, shell500, real], sigset)
    assert out == [real]


def test_filter_wildcard_hits_empty_set_passthrough():
    hits = [FfufHit(url="http://x/a", fuzz_value="a", status=200, length=9903,
                    words=1, lines=1, content_type="text/html")]
    # empty set (probe failed / filter off) must never suppress anything
    assert filter_wildcard_hits(hits, frozenset()) == hits


def test_collect_wildcard_signatures_captures_spa_shell(spa_server_url):
    sigs = collect_wildcard_signatures(spa_server_url, attempts=3)
    assert len(sigs) == 1  # every random path -> one stable shell shape
    expected = probe_wildcard_signature(spa_server_url + "/anything_here")
    assert expected is not None
    assert sigs == {expected}


def test_probe_wildcard_signature_captures_spa_shell(spa_server_url):
    sig = probe_wildcard_signature(spa_server_url + "/")
    assert sig is not None
    status, _ = sig
    # any unknown path answers 200; the body length is the fixed shell.
    assert status == 200
    assert sig == probe_wildcard_signature(spa_server_url + "/anything_here")


def test_run_ffuf_wildcard_filter_drops_shell_hits(monkeypatch, tmp_path, spa_server_url):
    """With wildcard_filter on, ffuf hits matching the SPA shell signature
    are dropped; distinct endpoints survive."""
    sig = probe_wildcard_signature(spa_server_url + "/")
    assert sig is not None
    shell_len = sig[1]
    results = [
        _hit("api", 200, shell_len + 512),   # real endpoint, distinct size
        _hit("zzzz", 200, shell_len),        # same as every path -> drop
    ]
    wl = _fake_ffuf(monkeypatch, tmp_path, results)
    wl.write_text("api\nzzzz\n")
    hits = run_ffuf(
        spa_server_url + "/", wl,
        options=FfufOptions(wildcard_filter=True),
    )
    assert [h.fuzz_value for h in hits] == ["api"]


# --- Authenticated discovery (auth_extra_args -> -H flags) ---


def test_auth_extra_args_builds_dash_h_pairs():
    from src.config import Settings

    args = auth_extra_args(
        Settings(
            auth_cookie="session=abc",
            auth_bearer="tok123",
            auth_header="X-Api-Key: 9876",
        )
    )
    assert args == [
        "-H", "Cookie: session=abc",
        "-H", "Authorization: Bearer tok123",
        "-H", "X-Api-Key: 9876",
    ]


def test_auth_extra_args_empty_without_auth():
    from src.config import Settings

    assert auth_extra_args(Settings()) == []


def test_run_ffuf_passes_auth_headers(monkeypatch, tmp_path):
    from src.config import Settings

    seen: dict = {}

    def fake_run(cmd, capture_output, text, timeout, check):  # noqa: ARG001
        seen["cmd"] = cmd
        with open(cmd[cmd.index("-o") + 1], "w", encoding="utf-8") as f:
            json.dump({"results": []}, f)
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    wl = tmp_path / "wl.txt"
    wl.write_text("a\n")
    run_ffuf(
        "http://target.test/",
        wl,
        options=FfufOptions(
            extra_args=auth_extra_args(
                Settings(auth_cookie="session=abc", auth_bearer="tok123")
            )
        ),
    )
    cmd = seen["cmd"]
    i = cmd.index("-H")
    assert cmd[i + 1] == "Cookie: session=abc"
    assert cmd[i + 3] == "Authorization: Bearer tok123"