"""Verify stdio MCP protocol, live SIGINT, and EPIPE behavior through the built wheel."""

# omni:disable-file [repeated-literal] -- JSON-RPC wire keys and CLI arguments read clearest inline; constants would only restate them

from __future__ import annotations

import dataclasses
import datetime
import json
import signal
import subprocess
import sys
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

import pytest

if TYPE_CHECKING:
    import pathlib

    from .conftest import Outcome, Venv

INTERRUPT_TIMEOUT = datetime.timedelta(seconds=10)
MCP_EXPECTED_REPLY_COUNT = 4
SIGINT_EXIT_CODE = 130


@dataclasses.dataclass(frozen=True, slots=True)
class McpRoundtrip:
    """Captured process outcome and decoded JSON-RPC replies from one MCP session."""

    outcome: Outcome
    replies: tuple[Mapping[str, Any], ...]


@dataclasses.dataclass(frozen=True, slots=True)
class McpInterruptOutcome:
    """Initial handshake reply and post-SIGINT exit status from live `adfontes mcp`."""

    init_reply: Mapping[str, Any]
    exit_code: int
    stderr: str


@pytest.fixture(scope="session")
def mcp_roundtrip(installed_venv: Venv) -> McpRoundtrip:
    """Run one initialize/tools-list/null-id/batch session and return its outcome and replies."""
    frames = (
        "\n".join(
            [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {"protocolVersion": "2025-11-25"},
                    }
                ),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                json.dumps({"jsonrpc": "2.0", "id": None, "method": "ping"}),
                json.dumps([{"jsonrpc": "2.0", "id": 3, "method": "ping"}]),
            ]
        )
        + "\n"
    )
    outcome = installed_venv.run(
        [str(installed_venv.executable("adfontes")), "mcp"],
        stdin=frames,
    )
    replies = (
        tuple(
            json.loads(line.rstrip("\r\n"))
            for line in outcome.stdout.splitlines()
            if line.rstrip("\r\n")
        )
        if outcome.exit_code == 0
        else ()
    )
    return McpRoundtrip(outcome=outcome, replies=replies)


def test_mcp_session_exits_cleanly(mcp_roundtrip: McpRoundtrip) -> None:
    """Verify the batched MCP roundtrip process exits zero without stderr and returns 4 lines."""
    assert mcp_roundtrip.outcome.exit_code == 0, mcp_roundtrip.outcome.stderr
    assert mcp_roundtrip.outcome.stderr == ""
    assert len(mcp_roundtrip.replies) == MCP_EXPECTED_REPLY_COUNT, mcp_roundtrip.replies


def test_mcp_handshake_and_tools_list(mcp_roundtrip: McpRoundtrip) -> None:
    """Verify MCP 2025-11-25 initialization negotiation and advertised tool catalog."""
    assert len(mcp_roundtrip.replies) == MCP_EXPECTED_REPLY_COUNT, mcp_roundtrip.outcome.stderr
    init_reply, tools_reply, _, _ = mcp_roundtrip.replies
    assert init_reply["result"]["protocolVersion"] == "2025-11-25"
    tools = tools_reply["result"]["tools"]
    assert [tool["name"] for tool in tools] == ["fetch", "slice_pdf"]


def test_mcp_null_id_rejected(mcp_roundtrip: McpRoundtrip) -> None:
    """Verify incoming null-id requests are rejected with `-32600` per MCP."""
    assert len(mcp_roundtrip.replies) == MCP_EXPECTED_REPLY_COUNT, mcp_roundtrip.outcome.stderr
    _, _, null_id_reply, _ = mcp_roundtrip.replies
    assert null_id_reply["id"] is None
    assert null_id_reply["error"]["code"] == -32600


def test_mcp_batch_rejection(mcp_roundtrip: McpRoundtrip) -> None:
    """Verify MCP rejects JSON-RPC batch arrays with `-32600`."""
    assert len(mcp_roundtrip.replies) == MCP_EXPECTED_REPLY_COUNT, mcp_roundtrip.outcome.stderr
    _, _, _, batch_reply = mcp_roundtrip.replies
    assert batch_reply["error"]["code"] == -32600


@pytest.mark.skipif(sys.platform == "win32", reason="Unix SIGINT delivery over live stdio")
def test_mcp_live_sigint_exits_130_without_stderr(installed_venv: Venv) -> None:
    """Verify live `SIGINT` interrupts `adfontes mcp` cleanly with exit `130` and no traceback."""
    result = _run_mcp_interrupt(
        [str(installed_venv.executable("adfontes")), "mcp"],
        cwd=installed_venv.root,
        env=installed_venv.env,
        init_request={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        },
    )
    assert result.init_reply["result"]["protocolVersion"] == "2025-11-25"
    assert result.exit_code == SIGINT_EXIT_CODE
    assert result.stderr == ""


def test_mcp_closed_stdout_epipe(installed_venv: Venv) -> None:
    """Verify `adfontes mcp` exits cleanly without stderr noise on a closed stdout pipe."""
    outcome = installed_venv.run_closed_stdout(
        [str(installed_venv.executable("adfontes")), "mcp"],
        stdin=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n",
    )
    assert outcome.exit_code == 0
    assert outcome.stdout == ""
    assert outcome.stderr == ""


def _run_mcp_interrupt(
    command: Sequence[str],
    *,
    cwd: pathlib.Path,
    env: Mapping[str, str],
    init_request: Mapping[str, Any],
) -> McpInterruptOutcome:
    """Spawn `adfontes mcp`, exchange `initialize`, send `SIGINT` while stdin stays open."""
    process = subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    assert process.stdin is not None
    assert process.stdout is not None
    assert process.stderr is not None
    try:
        process.stdin.write(json.dumps(dict(init_request)) + "\n")
        process.stdin.flush()
        raw_reply = process.stdout.readline().rstrip("\r\n")
        init_reply = json.loads(raw_reply)
        process.send_signal(signal.SIGINT)
        exit_code = process.wait(timeout=INTERRUPT_TIMEOUT.total_seconds())
        stderr = process.stderr.read()
        return McpInterruptOutcome(
            init_reply=init_reply,
            exit_code=exit_code,
            stderr=stderr,
        )
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdin.close()
        process.stdout.close()
        process.stderr.close()
