#!/usr/bin/env python3
"""Version 1 CLI/MCP/HTTP parity against one disposable store and shared fixture.

Run after `cargo build --workspace --locked`, or set ARGUS_PARITY_BIN_DIR to a directory
holding argus, argus-mcp and argus-http. Every path the adapters use lies in a temporary
directory, the embedding model is deliberately absent (so `find` answers degraded on every
adapter), and the script never prints any event payload.
"""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(os.environ.get("ARGUS_PARITY_BIN_DIR", ROOT / "target/debug"))
FIXTURE = json.loads((ROOT / "test/fixture/read/v1.json").read_text())
# A non-UTC offset, so a date-only bound is not trivially UTC midnight.
OFFSET = "+10:00"
LOCAL = timezone(timedelta(hours=10))


def calendar_windows(ts):
    """Calendar `events` windows around one ledger timestamp, each with its epoch equivalent:
    exact inclusive endpoints, date-only local midnight, and RFC 3339 instants in UTC and
    another offset."""
    local = datetime.fromtimestamp(ts, LOCAL)
    midnight = int(local.replace(hour=0, minute=0, second=0).timestamp())
    utc = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    plus2 = datetime.fromtimestamp(ts, timezone(timedelta(hours=2))).strftime("%Y-%m-%dT%H:%M:%S+02:00")
    exact = local.strftime("%Y-%m-%d %H:%M:%S")
    day = local.strftime("%Y-%m-%d")
    return [
        ({"since": exact, "until": exact}, {"since": ts, "until": ts}),
        ({"since": utc}, {"since": ts}),
        ({"until": plus2}, {"until": ts}),
        ({"since": exact, "until": utc}, {"since": ts, "until": ts}),
        ({"since": day}, {"since": midnight}),
        ({"until": day}, {"until": midnight}),
        ({"since": str(ts + 1)}, {"since": ts + 1}),
    ]


def window_args(window):
    return [arg for key, value in window.items() for arg in (f"--{key}", str(value))]


def run(args, env):
    proc = subprocess.run(args, env=env, text=True, capture_output=True, timeout=30)
    if proc.returncode:
        raise AssertionError(f"{args[0]} exited {proc.returncode}: {proc.stderr[:400]}")
    return proc.stdout.strip()


def mcp_call(proc, method, params, seq):
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": seq, "method": method, "params": params}) + "\n")
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:
            raise AssertionError("MCP server closed")
        msg = json.loads(line)
        if msg.get("id") == seq:
            return msg


def main():
    with tempfile.TemporaryDirectory(prefix="argus-parity-") as tmp:
        directory = Path(tmp)
        db = directory / "argus.sqlite3"
        env = {k: v for k, v in os.environ.items() if not k.startswith("ARGUS_")}
        config = directory / "argus.json"
        config.write_text(json.dumps({"version": 1, "state_dir": str(directory / "state"),
            "cache_dir": str(directory / "cache"), "log_dir": str(directory / "log"),
            "capture_policy": str(directory / "capture.json"), "utc_offset": OFFSET}))
        env["ARGUS_CONFIG"] = str(config)
        env["ARGUS_DB"] = str(db)
        run([str(BIN / "argus"), "migrate", "--init"], env)
        for row in FIXTURE["events"]:
            payload = {key: row[key] for key in ("scope", "session", "status")}
            run([str(BIN / "argus"), "log", "--kind", row["kind"], "--source", row["source"],
                 "--confidence", "high", "--payload", json.dumps(payload)], env)
        linked = FIXTURE["linked_event"]
        linked_path = ROOT / "test/fixture/read" / linked["ref_file"]
        run([str(BIN / "argus"), "log", "--kind", linked["kind"], "--source", linked["source"],
             "--confidence", "high", "--ref", str(linked_path),
             "--payload", json.dumps({"session":linked["session"],"status":linked["status"]})], env)
        run([str(BIN / "argus"), "index", *[str(ROOT / "test/fixture/read" / name)
            for name in FIXTURE["search_files"]]], env)
        cli_events = json.loads(run([str(BIN / "argus"), "--json", "events", "--kind", "ai", "--limit", "1", "--offset", "1"], env))
        cli_find = json.loads(run([str(BIN / "argus"), "--json", "find", FIXTURE["search"], "--limit", "10"], env))
        cli_health = json.loads(run([str(BIN / "argus"), "health"], env))
        cli_event = json.loads(run([str(BIN / "argus"), "event", "1"], env))
        cli_dupes = json.loads(run([str(BIN / "argus"), "duplicates"], env))
        cli_capabilities = json.loads(run([str(BIN / "argus"), "capabilities"], env))
        cli_source = json.loads(run([str(BIN / "argus"), "source", str(cli_find["items"][0]["file_id"])], env))
        cli_empty = json.loads(run([str(BIN / "argus"), "--json", "events", "--kind", "absent"], env))
        cli_find_page = json.loads(run([str(BIN / "argus"), "--json", "find", FIXTURE["search"],
            "--limit", "1", "--offset", "1"], env))
        cli_find_filtered = json.loads(run([str(BIN / "argus"), "--json", "find", FIXTURE["search"],
            "--source", linked["source"], "--session", linked["session"], "--kind", linked["kind"],
            "--status", linked["status"]], env))
        cli_find_scope = json.loads(run([str(BIN / "argus"), "--json", "find", FIXTURE["search"],
            "--scope", str(linked_path)], env))
        first_ts = json.loads(run([str(BIN / "argus"), "event", "1"], env))["item"]["ts"]
        windows = calendar_windows(first_ts)
        cli_windows = []
        for calendar, epoch in windows:
            by_calendar = json.loads(run([str(BIN / "argus"), "--json", "events", "--limit", "100",
                *window_args(calendar)], env))
            by_epoch = json.loads(run([str(BIN / "argus"), "--json", "events", "--limit", "100",
                *window_args(epoch)], env))
            assert by_calendar == by_epoch, (calendar, epoch)
            cli_windows.append(by_calendar)
        assert cli_windows[0]["total"] >= 1 and all(i["ts"] == first_ts for i in cli_windows[0]["items"])
        all_events = json.loads(run([str(BIN / "argus"), "--json", "events", "--limit", "100"], env))
        # a date alone is midnight: `since` keeps the whole day, `until` is not widened to its end
        assert cli_windows[4]["total"] == all_events["total"]
        assert cli_windows[5]["total"] == 0 or windows[5][1]["until"] == first_ts
        for bad in (["--since", "2026-02-30"], ["--until", "2026-11-09 24:00"],
                    ["--since", "2026-11-09T17:30:00.5Z"], ["--since", "99999999999999999999"],
                    ["--since", "2026-11-10", "--until", "2026-11-09"]):
            refused = subprocess.run([str(BIN / "argus"), "--json", "events", *bad], env=env,
                                     capture_output=True, text=True, timeout=5)
            assert refused.returncode == 2 and not refused.stdout, (bad, refused.returncode)

        mcp = subprocess.Popen([str(BIN / "argus-mcp")], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True, env=env, bufsize=1)
        try:
            init = mcp_call(mcp, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "argus-parity", "version": "1"}}, 1)
            assert "result" in init, init
            mcp.stdin.write(json.dumps({"jsonrpc":"2.0","method":"notifications/initialized"})+"\n")
            mcp.stdin.flush()
            def tool(name, arguments, seq):
                result = mcp_call(mcp, "tools/call", {"name": name, "arguments": arguments}, seq)["result"]
                assert not result.get("isError"), result
                return json.loads(result["content"][0]["text"])
            mcp_events = tool("events", {"kind":"ai","limit":1,"offset":1}, 2)
            mcp_find = tool("find", {"query":FIXTURE["search"],"limit":10}, 3)
            mcp_health = tool("health", {}, 4)
            mcp_event = tool("event", {"id":1}, 6)
            mcp_dupes = tool("duplicates", {}, 7)
            mcp_capabilities = tool("capabilities", {}, 8)
            mcp_source = tool("source", {"id":cli_find["items"][0]["file_id"]}, 9)
            mcp_empty = tool("events", {"kind":"absent"}, 11)
            mcp_find_page = tool("find", {"query":FIXTURE["search"],"limit":1,"offset":1}, 12)
            filter_args = {"query":FIXTURE["search"],"source":linked["source"],"session":linked["session"],
                           "kind":linked["kind"],"status":linked["status"]}
            mcp_find_filtered = tool("find", filter_args, 13)
            mcp_find_scope = tool("find", {"query":FIXTURE["search"],"scope":str(linked_path)}, 14)
            mcp_missing_event = tool("event", {"id":99999}, 15)
            mcp_missing_source = tool("source", {"id":99999}, 16)
            bad_mcp = mcp_call(mcp, "tools/call", {"name":"events","arguments":{"limit":0}}, 10)
            assert bad_mcp["result"].get("isError") is True
            # calendar strings and JSON numbers give the CLI's pages
            mcp_windows = []
            for n, (calendar, epoch) in enumerate(windows):
                by_calendar = tool("events", {"limit":100, **calendar}, 100 + 2 * n)
                by_number = tool("events", {"limit":100, **{k: int(v) for k, v in epoch.items()}}, 101 + 2 * n)
                assert by_calendar == by_number == cli_windows[n], (calendar, epoch)
                mcp_windows.append(by_calendar)
            for n, bad in enumerate(({"since":"2026-02-30"}, {"until":"yesterday"}, {"since":1.5},
                                     {"since":"2026-11-10","until":"2026-11-09"})):
                refused = mcp_call(mcp, "tools/call", {"name":"events","arguments":bad}, 200 + n)
                assert "error" in refused or refused["result"].get("isError") is True, (bad, refused)
            tools = mcp_call(mcp, "tools/list", {}, 5)["result"]["tools"]
            events_tool = next(t for t in tools if t["name"] == "events")
            bound_schema = json.dumps(events_tool["inputSchema"])
            assert "configured UTC offset" in bound_schema and "RFC 3339" in bound_schema
            assert "configured UTC offset" in events_tool["description"] and "RFC 3339" in events_tool["description"]
            assert {"events","event","source","find","duplicates","health","capabilities"} <= {t["name"] for t in tools}
            by_name = {t["name"]:t for t in tools}
            for name in ("events","event","source","find","duplicates","health","capabilities"):
                assert by_name[name]["annotations"]["readOnlyHint"] is True
            for name in ("log","propose"):
                assert by_name[name]["annotations"]["readOnlyHint"] is False
        finally:
            mcp.terminate()
            mcp.wait(timeout=5)

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        env["ARGUS_HTTP_ADDR"] = f"127.0.0.1:{port}"
        refused = subprocess.run([str(BIN / "argus-http")], env={**env,"ARGUS_HTTP_ADDR":f"0.0.0.0:{port}"},
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        assert refused.returncode == 78, "non-loopback bind must be a configuration error (78)"
        http = subprocess.Popen([str(BIN / "argus-http")], env=env, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        try:
            base = f"http://127.0.0.1:{port}"
            for _ in range(100):
                try:
                    urllib.request.urlopen(base + "/api/v1/health", timeout=0.1)
                    break
                except urllib.error.HTTPError:
                    break
                except (urllib.error.URLError, TimeoutError):
                    time.sleep(0.02)
            else:
                raise AssertionError("HTTP did not start")
            def get(route):
                req = urllib.request.Request(base + route)
                with urllib.request.urlopen(req, timeout=15) as response:
                    assert response.headers["Cache-Control"] == "no-store"
                    assert response.headers["X-Content-Type-Options"] == "nosniff"
                    return json.load(response)
            def expect_http_error(route, expected_status):
                try:
                    get(route)
                except urllib.error.HTTPError as e:
                    assert e.code == expected_status, (route, e.code)
                    body = json.load(e)
                    assert body["version"] == 1 and body["error"]["code"]
                    return body
                raise AssertionError(f"{route} accepted")
            http_events = get("/api/v1/events?kind=ai&limit=1&offset=1")
            http_find = get("/api/v1/find?" + urllib.parse.urlencode({"q":FIXTURE["search"],"limit":10}))
            http_health = get("/api/v1/health")
            http_event = get("/api/v1/event?id=1")
            http_source = get("/api/v1/source?id=" + str(cli_find["items"][0]["file_id"]))
            http_dupes = get("/api/v1/duplicates")
            http_capabilities = get("/api/v1/capabilities")
            http_empty = get("/api/v1/events?kind=absent")
            http_find_page = get("/api/v1/find?" + urllib.parse.urlencode({"q":FIXTURE["search"],"limit":1,"offset":1}))
            http_find_filtered = get("/api/v1/find?" + urllib.parse.urlencode({"q":FIXTURE["search"],
                "source":linked["source"],"session":linked["session"],"kind":linked["kind"],"status":linked["status"]}))
            http_find_scope = get("/api/v1/find?" + urllib.parse.urlencode({"q":FIXTURE["search"],"scope":str(linked_path)}))
            assert cli_events == mcp_events == http_events
            # HTTP keeps numeric bounds; its epoch pages equal the CLI/MCP calendar pages
            for n, (calendar, epoch) in enumerate(windows):
                http_window = get("/api/v1/events?" + urllib.parse.urlencode({"limit":100, **epoch}))
                assert cli_windows[n] == mcp_windows[n] == http_window, (calendar, epoch)
            assert cli_find == mcp_find == http_find
            assert cli_health == mcp_health == http_health
            assert cli_event == mcp_event == http_event
            assert cli_source == mcp_source == http_source
            assert cli_dupes == mcp_dupes == http_dupes
            assert cli_capabilities == mcp_capabilities == http_capabilities
            assert cli_empty == mcp_empty == http_empty and cli_empty["total"] == 0
            assert cli_find_page == mcp_find_page == http_find_page
            assert cli_find_filtered == mcp_find_filtered == http_find_filtered
            assert cli_find_scope == mcp_find_scope == http_find_scope
            assert http_events["total"] == 2 and http_events["items"][0]["id"] == 1
            assert http_find["total"] == 2 and {Path(h["path"]).name for h in http_find["items"]} == set(FIXTURE["search_files"])
            assert http_find_page["total"] == 2 and len(http_find_page["items"]) == 1
            assert http_find_page["items"][0]["file_id"] == http_find["items"][1]["file_id"]
            assert http_find_filtered["total"] == 1 and http_find_filtered["items"][0]["path"] == str(linked_path)
            assert http_find_scope["total"] == 1 and http_find_scope["items"][0]["path"] == str(linked_path)
            assert http_find["degraded"] is True and http_find_filtered["degraded"] is True
            assert mcp_missing_event == {"version":1,"item":None}
            assert mcp_missing_source == {"version":1,"item":None}
            expect_http_error("/api/v1/events?limit=0", 400)
            expect_http_error("/api/v1/events?limit=1&limit=2", 400)
            expect_http_error("/api/v1/events?kind=%ZZ", 400)
            expect_http_error("/api/v1/find?q=silver&limit=1&limit=2", 400)
            expect_http_error("/api/v1/health?unexpected=1", 400)
            expect_http_error("/api/v1/capabilities?unexpected=1", 400)
            expect_http_error("/api/v1/event?id=99999", 404)
            expect_http_error("/api/v1/source?id=99999", 404)
            bad_cli = subprocess.run([str(BIN / "argus"), "--json", "events", "--limit", "0"],
                                     env=env, capture_output=True, text=True, timeout=5)
            assert bad_cli.returncode == 2
            for cmd in ("event","source"):
                absent = subprocess.run([str(BIN / "argus"), cmd, "99999"], env=env,
                                        capture_output=True, text=True, timeout=5)
                assert absent.returncode == 2
            # No authentication layer by design (single-operator loopback service): a plain
            # loopback read succeeds; write methods stay refused.
            with urllib.request.urlopen(base + "/api/v1/events", timeout=2) as response:
                assert response.status == 200
                assert "default-src 'none'" in response.headers["Content-Security-Policy"]
            try:
                urllib.request.urlopen(urllib.request.Request(base + "/api/v1/events", data=b"x"),
                    timeout=2)
            except urllib.error.HTTPError as e:
                assert e.code == 405
                body = json.load(e)
                assert body["version"] == 1 and body["error"]["code"] == "method_not_allowed"
            else:
                raise AssertionError("write method accepted")

            # Legacy lexical search is still exposed by all three adapters.
            # A source changed after indexing must carry the same freshness bit
            # everywhere, with the old indexed snippet hidden.
            stale_path = directory / "legacy-stale.md"
            marker = "legacyfreshnessmarker"
            stale_path.write_text(f"# Indexed fixture\n{marker} original text.\n")
            run([str(BIN / "argus"), "index", str(stale_path)], env)
            legacy_mcp = subprocess.Popen([str(BIN / "argus-mcp")], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=env, bufsize=1)
            try:
                assert "result" in mcp_call(legacy_mcp, "initialize",
                    {"protocolVersion":"2025-06-18","capabilities":{},
                     "clientInfo":{"name":"argus-stale-parity","version":"1"}}, 31)
                legacy_mcp.stdin.write(json.dumps({"jsonrpc":"2.0",
                    "method":"notifications/initialized"})+"\n")
                legacy_mcp.stdin.flush()
                def mcp_legacy_search(seq):
                    result = mcp_call(legacy_mcp, "tools/call",
                        {"name":"search","arguments":{"query":marker,"limit":10}}, seq)["result"]
                    assert not result.get("isError"), result
                    return json.loads(result["content"][0]["text"])
                def legacy_triplet(seq):
                    cli = json.loads(run([str(BIN / "argus"), "--json", "search", marker], env))
                    mcp_rows = mcp_legacy_search(seq)
                    http_rows = get("/api/search?" + urllib.parse.urlencode({"q":marker,"n":10}))
                    assert cli == mcp_rows == http_rows["results"]
                    assert http_rows["count"] == len(cli) == 1
                    return cli[0]
                fresh = legacy_triplet(32)
                assert fresh["path"] == str(stale_path) and fresh["stale"] is False
                assert marker in fresh["snippet"]
                def find_triplet(seq):
                    cli = json.loads(run([str(BIN / "argus"), "--json", "find", marker,
                        "--limit", "10"], env))
                    result = mcp_call(legacy_mcp, "tools/call",
                        {"name":"find","arguments":{"query":marker,"limit":10}}, seq)["result"]
                    assert not result.get("isError"), result
                    mcp_page = json.loads(result["content"][0]["text"])
                    http_page = get("/api/v1/find?" + urllib.parse.urlencode({"q":marker,"limit":10}))
                    assert cli == mcp_page == http_page
                    assert cli["total"] == 1 and len(cli["items"]) == 1
                    return cli["items"][0]
                fresh_find = find_triplet(34)
                assert fresh_find["path"] == str(stale_path) and fresh_find["stale"] is False
                stale_path.write_text("# Changed fixture\nThe indexed term is gone.\n")
                stale = legacy_triplet(33)
                assert stale["path"] == str(stale_path) and stale["stale"] is True
                assert marker not in stale["snippet"] and "snippet hidden" in stale["snippet"]
                stale_find = find_triplet(35)
                assert stale_find["path"] == str(stale_path) and stale_find["stale"] is True
                assert marker not in stale_find["snippet"] and "source changed since indexing" in stale_find["snippet"]
            finally:
                legacy_mcp.terminate()
                legacy_mcp.wait(timeout=5)
            print("PASS: CLI/MCP/HTTP version-1 parity; calendar and numeric event windows; filtered and paged find, degraded vector, empty and missing IDs, invalid URL/input, loopback and method guards; stale-source find and legacy search")
        finally:
            http.terminate()
            http.wait(timeout=5)


if __name__ == "__main__":
    main()
