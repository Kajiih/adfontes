"""Verify built adfontes cp310-abi3 wheels and optional source distributions."""

# omni:disable-file [repeated-literal] -- CLI arguments read clearest inline; constants would only restate them

from __future__ import annotations

import dataclasses
import email.parser
import inspect
import pathlib
import sys
from collections.abc import Sequence
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from .conftest import NativeRunner, Outcome, Venv, WheelArchive

MAX_WHEEL_BYTES = 15 * 1024 * 1024
EXTENSION_ENTRY = "adfontes/_adfontes.abi3.so"
REQUIRED_ENTRIES = frozenset(
    {
        "adfontes/__init__.py",
        "adfontes/__main__.py",
        "adfontes/_cli.py",
        "adfontes/_adfontes.pyi",
        "adfontes/py.typed",
    }
)


@dataclasses.dataclass(frozen=True, slots=True)
class CliCase:
    """One CLI invocation and its expected exit status and stream substrings."""

    args: Sequence[str]
    exit_code: int
    stdout_contains: str = ""
    stderr_contains: str = ""


CLI_CASES = (
    CliCase(("--version",), 0, stdout_contains="adfontes "),
    CliCase(("--help",), 0, stdout_contains="Usage: adfontes"),
    CliCase(("fetch", "--help"), 0, stdout_contains="Usage: adfontes fetch"),
    CliCase(("slice-pdf", "--help"), 0, stdout_contains="Usage: adfontes slice-pdf"),
    CliCase(("mcp", "--help"), 0, stdout_contains="Usage: adfontes mcp"),
    CliCase(
        ("fetch", "ftp://example.org/disallowed"), 1, stderr_contains="safety block"
    ),
    CliCase(
        ("fetch", "2409.13740", "--max-pdf-mib", "0"),
        2,
        stderr_contains="--max-pdf-mib",
    ),
    CliCase(("slice-pdf", "/tmp/paper.pdf", "-p", "5-2"), 2, stderr_contains="--pages"),
    CliCase(("unknown-subcommand",), 2, stderr_contains="Usage:"),
)
MODULE_PARITY_FLAGS = ("--version", "--help")
CLOSED_PIPE_CASES = (
    CliCase(("--version",), 0),
    CliCase(("--help",), 0),
)


@pytest.fixture(scope="session")
def wheel_cli_outcomes(installed_venv: Venv) -> dict[tuple[str, ...], Outcome]:
    """Run each `CLI_CASES` invocation once per installed-wheel session."""
    executable = str(installed_venv.executable("adfontes"))
    return {
        tuple(case.args): installed_venv.run([executable, *case.args])
        for case in CLI_CASES
    }


@pytest.fixture(scope="session")
def native_cli_outcomes(native_runner: NativeRunner) -> dict[tuple[str, ...], Outcome]:
    """Run each `CLI_CASES` invocation once for the standalone reference binary."""
    return {tuple(case.args): native_runner.run(case.args) for case in CLI_CASES}


def test_wheel_archive_tag_and_size(wheel_artifact: pathlib.Path) -> None:
    """Verify the built wheel uses the `cp310-abi3` tag and fits within the size ceiling."""
    assert "-cp310-abi3-" in wheel_artifact.name
    assert wheel_artifact.stat().st_size <= MAX_WHEEL_BYTES


def test_wheel_archive_entries_and_no_scripts(wheel_archive: WheelArchive) -> None:
    """Verify required package files are present and no script stubs are packaged."""
    assert REQUIRED_ENTRIES <= wheel_archive.entries
    assert wheel_archive.script_entries == ()


def test_wheel_abi3_tag_and_single_extension(wheel_archive: WheelArchive) -> None:
    """Verify `.dist-info/WHEEL` declares `cp310-abi3` and packs one native extension."""
    assert EXTENSION_ENTRY in wheel_archive.entries
    assert sum(name.endswith(".so") for name in wheel_archive.entries) == 1
    assert "Tag: cp310-abi3-" in wheel_archive.wheel_metadata


def test_wheel_license_metadata(wheel_archive: WheelArchive) -> None:
    """Verify `.dist-info/METADATA` uses PEP 639 headers without legacy license fields."""
    headers = email.parser.Parser().parsestr(wheel_archive.metadata, headersonly=True)
    classifiers = headers.get_all("Classifier", [])
    assert headers.get("License-Expression")
    assert "License" not in headers
    assert not any(entry.startswith("License ::") for entry in classifiers)


def test_wheel_license_files(wheel_archive: WheelArchive) -> None:
    """Verify every declared `License-File` is bundled under `.dist-info/licenses/`."""
    headers = email.parser.Parser().parsestr(wheel_archive.metadata, headersonly=True)
    license_files = headers.get_all("License-File", [])
    assert license_files
    assert set(license_files) <= wheel_archive.license_entries


def test_wheel_bundles_third_party_notices(wheel_archive: WheelArchive) -> None:
    """Verify the wheel declares the vendored data's license and bundles its notice."""
    expected_licenses = {"LICENSE", "THIRD_PARTY_NOTICES"}
    headers = email.parser.Parser().parsestr(wheel_archive.metadata, headersonly=True)
    assert headers.get("License-Expression") == "MIT AND BSD-3-Clause"
    assert set(headers.get_all("License-File", [])) == expected_licenses
    assert wheel_archive.license_entries == expected_licenses


def test_native_extension_exports_run_cli(installed_venv: Venv) -> None:
    """Verify the compiled extension imports cleanly and exposes callable `run_cli`."""
    outcome = installed_venv.run(
        [
            str(installed_venv.executable("python")),
            "-c",
            "from adfontes._adfontes import run_cli; assert callable(run_cli)",
        ]
    )
    assert outcome.exit_code == 0, outcome.stderr


def test_cli_main_maps_keyboard_interrupt_to_130(installed_venv: Venv) -> None:
    """Verify `_cli.main` exits with 130 when `run_cli` raises `KeyboardInterrupt`."""
    script = inspect.cleandoc(
        """
        import adfontes._cli as cli

        def interrupt(_args):
            raise KeyboardInterrupt

        cli.run_cli = interrupt
        cli.main()
        """
    )
    outcome = installed_venv.run(
        [str(installed_venv.executable("python")), "-c", script]
    )
    assert outcome.exit_code == 130
    assert outcome.stderr == ""


def test_cli_main_preserves_committed_exit_code_on_late_keyboard_interrupt(
    installed_venv: Venv,
) -> None:
    """Verify `_cli.main` keeps Rust's exit code if `KeyboardInterrupt` arrives after `run_cli`."""
    script = inspect.cleandoc(
        """
        import builtins
        import adfontes._cli as cli

        real_system_exit = builtins.SystemExit

        class LateInterruptSystemExit(real_system_exit):
            interrupted_once = False

            def __init__(self, *args):
                if not type(self).interrupted_once:
                    type(self).interrupted_once = True
                    raise KeyboardInterrupt
                super().__init__(*args)

        cli.run_cli = lambda _args: 7
        builtins.SystemExit = LateInterruptSystemExit
        try:
            cli.main()
        finally:
            builtins.SystemExit = real_system_exit
        """
    )
    outcome = installed_venv.run(
        [str(installed_venv.executable("python")), "-c", script]
    )
    assert outcome.exit_code == 7
    assert outcome.stderr == ""


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS Mach-O signature check")
def test_macos_extension_codesign(installed_venv: Venv) -> None:
    """Verify the installed `_adfontes.abi3.so` retains a valid Mach-O code signature."""
    locate = installed_venv.run(
        [
            str(installed_venv.executable("python")),
            "-c",
            "import adfontes._adfontes as m; print(m.__file__)",
        ]
    )
    assert locate.exit_code == 0, locate.stderr
    installed_venv.check(
        ["codesign", "--verify", "--strict", locate.stdout.rstrip("\n")]
    )


@pytest.mark.parametrize("case", CLI_CASES, ids=lambda case: "_".join(case.args))
def test_cli_subcommands(
    wheel_cli_outcomes: dict[tuple[str, ...], Outcome],
    case: CliCase,
) -> None:
    """Verify wheel console entrypoint exit codes and stream snippets across subcommands."""
    outcome = wheel_cli_outcomes[tuple(case.args)]
    assert outcome.exit_code == case.exit_code, outcome.stderr
    assert case.stdout_contains in outcome.stdout
    assert case.stderr_contains in outcome.stderr


@pytest.mark.parametrize("case", CLI_CASES, ids=lambda case: "_".join(case.args))
def test_native_binary_parity(
    native_cli_outcomes: dict[tuple[str, ...], Outcome],
    wheel_cli_outcomes: dict[tuple[str, ...], Outcome],
    case: CliCase,
) -> None:
    """Verify exact exit-code, stdout, and stderr parity against the standalone binary."""
    assert wheel_cli_outcomes[tuple(case.args)] == native_cli_outcomes[tuple(case.args)]


@pytest.mark.parametrize("cli_flag", MODULE_PARITY_FLAGS)
def test_python_module_entrypoint_parity(
    installed_venv: Venv,
    wheel_cli_outcomes: dict[tuple[str, ...], Outcome],
    cli_flag: str,
) -> None:
    """Verify `python -m adfontes` matches the installed `adfontes` console script."""
    via_module = installed_venv.run(
        [str(installed_venv.executable("python")), "-m", "adfontes", cli_flag]
    )
    assert via_module == wheel_cli_outcomes[(cli_flag,)]


@pytest.mark.parametrize(
    "case", CLOSED_PIPE_CASES, ids=lambda case: "_".join(case.args)
)
def test_cli_closed_stdout_epipe(installed_venv: Venv, case: CliCase) -> None:
    """Verify CLI invocations exit cleanly without stderr noise on closed stdout pipes."""
    outcome = installed_venv.run_closed_stdout(
        [str(installed_venv.executable("adfontes")), *case.args]
    )
    assert outcome.exit_code == case.exit_code
    assert outcome.stdout == ""
    assert outcome.stderr == ""


def test_sdist_locked_build_and_version(sdist_venv: Venv) -> None:
    """Verify the source distribution builds cleanly with `--locked` and runs `--version`."""
    outcome = sdist_venv.run([str(sdist_venv.executable("adfontes")), "--version"])
    assert outcome.exit_code == 0, outcome.stderr
    assert outcome.stdout.startswith("adfontes ")
