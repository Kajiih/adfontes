"""Pytest fixtures and isolated virtual environment helpers for wheel verification."""

from __future__ import annotations

import dataclasses
import datetime
import os
import pathlib
import shutil
import subprocess
import sys
import zipfile
from collections.abc import Mapping, Sequence

import pytest

TIMEOUT = datetime.timedelta(minutes=2)
SDIST_BUILD_TIMEOUT = datetime.timedelta(minutes=10)


@dataclasses.dataclass(frozen=True, slots=True)
class Outcome:
    """Exit status and captured streams of one process."""

    exit_code: int
    stdout: str
    stderr: str


@dataclasses.dataclass(frozen=True, slots=True)
class SuiteConfig:
    """Resolved CLI configuration shared across the verification session."""

    wheel: pathlib.Path | None
    sdist: pathlib.Path | None
    interpreters: tuple[str, ...]
    reference_binary: pathlib.Path | None


@dataclasses.dataclass(frozen=True, slots=True)
class WheelArchive:
    """Extracted entry inventory and core metadata of the built wheel archive."""

    entries: frozenset[str]
    script_entries: tuple[str, ...]
    license_entries: frozenset[str]
    wheel_metadata: str
    metadata: str


@dataclasses.dataclass(frozen=True, slots=True)
class NativeRunner:
    """Isolated runner bound to the standalone native `adfontes` reference binary."""

    binary: pathlib.Path
    root: pathlib.Path
    env: Mapping[str, str]

    def run(self, args: Sequence[str]) -> Outcome:
        """Run the standalone reference binary with `args` inside an isolated temp root."""
        return _run_command([str(self.binary), *args], cwd=self.root, env=self.env)


@dataclasses.dataclass(frozen=True, slots=True)
class Venv:
    """A fresh virtual environment isolated from user Python and host configuration."""

    root: pathlib.Path
    env: Mapping[str, str]

    @classmethod
    def create(cls, root: pathlib.Path, interpreter: str) -> Venv:
        """Create an isolated virtual environment under `root`."""
        xdg_dir = root / "xdg"
        xdg_dir.mkdir()
        env = _isolated_env(xdg_dir)
        _check_command(
            ["uv", "venv", "--python", interpreter, str(root / "venv")],
            cwd=root,
            env=env,
        )
        return cls(root=root, env=env)

    def executable(self, stem: str) -> pathlib.Path:
        """Return the path of console script or interpreter `stem` inside the environment."""
        scripts = ("Scripts", f"{stem}.exe") if os.name == "nt" else ("bin", stem)
        return self.root.joinpath("venv", *scripts)

    def install(self, artifact: pathlib.Path, extra_env: Mapping[str, str] | None = None) -> None:
        """Install a wheel or sdist into the environment with `uv pip`."""
        _check_command(
            [
                "uv",
                "pip",
                "install",
                "--python",
                str(self.executable("python")),
                str(artifact),
            ],
            cwd=self.root,
            env={**self.env, **(extra_env or {})},
            timeout=SDIST_BUILD_TIMEOUT,
        )

    def run(self, command: Sequence[str], *, stdin: str | None = None) -> Outcome:
        """Run `command` inside the virtual environment and capture its output."""
        return _run_command(command, cwd=self.root, env=self.env, stdin=stdin)

    def run_closed_stdout(self, command: Sequence[str], *, stdin: str | None = None) -> Outcome:
        """Run `command` with stdout connected to an already-closed pipe read end."""
        return _run_with_closed_stdout(command, cwd=self.root, env=self.env, stdin=stdin)

    def check(self, command: Sequence[str]) -> None:
        """Run `command` inside the environment and fail loudly on non-zero exit."""
        _check_command(command, cwd=self.root, env=self.env)


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register wheel, sdist, reference binary, and Python interpreter CLI flags."""
    group = parser.getgroup("adfontes wheel verification")
    group.addoption(
        "--wheel-dir",
        type=pathlib.Path,
        default=None,
        help="Optional directory containing the single built .whl artifact to verify.",
    )
    group.addoption(
        "--sdist-dir",
        type=pathlib.Path,
        default=None,
        help="Optional directory containing the single built .tar.gz source distribution.",
    )
    group.addoption(
        "--python",
        action="append",
        dest="python_interpreters",
        default=[],
        help="Interpreter passed to `uv venv --python` (repeatable; default: current Python).",
    )
    group.addoption(
        "--reference-binary",
        default=None,
        help="Standalone adfontes binary for output parity.",
    )


def pytest_ignore_collect(collection_path: pathlib.Path, config: pytest.Config) -> bool | None:
    """Skip wheel tests during ambient discovery unless `tests/wheel` is targeted directly."""
    if (
        config.getoption("--wheel-dir", default=None) is not None
        or config.getoption("--sdist-dir", default=None) is not None
    ):
        return None
    wheel_dir = pathlib.Path(__file__).resolve().parent
    if _wheel_dir_explicitly_targeted(config, wheel_dir):
        return None
    return True if collection_path.resolve().is_relative_to(wheel_dir) else None


def _wheel_dir_explicitly_targeted(config: pytest.Config, wheel_dir: pathlib.Path) -> bool:
    """Return true when pytest was invoked inside `wheel_dir` or passed a path under it."""
    invocation_dir = config.invocation_params.dir.resolve()
    if config.args_source == pytest.Config.ArgsSource.ARGS:
        return any(
            (invocation_dir / arg.split("::", 1)[0]).resolve().is_relative_to(wheel_dir)
            for arg in config.args
        )
    return invocation_dir.is_relative_to(wheel_dir)


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    """Parametrize every interpreter-backed fixture over `--python` entries."""
    if "interpreter" in metafunc.fixturenames:
        interpreters = _resolve_interpreters(metafunc.config)
        metafunc.parametrize("interpreter", interpreters, scope="session")


@pytest.fixture(scope="session")
def suite_config(request: pytest.FixtureRequest) -> SuiteConfig:
    """Return resolved wheel, sdist, interpreter, and reference binary paths."""
    wheel_dir: pathlib.Path | None = request.config.getoption("--wheel-dir")
    sdist_dir: pathlib.Path | None = request.config.getoption("--sdist-dir")
    if wheel_dir is None and sdist_dir is None:
        raise pytest.UsageError("at least one of --wheel-dir or --sdist-dir is required")
    try:
        wheel = _single_match(wheel_dir, "*.whl") if wheel_dir is not None else None
        sdist = _single_match(sdist_dir, "*.tar.gz") if sdist_dir is not None else None
    except ValueError as error:
        raise pytest.UsageError(str(error)) from error

    interpreters = _resolve_interpreters(request.config)

    reference_binary: pathlib.Path | None = None
    raw_reference: str | None = request.config.getoption("--reference-binary")
    if raw_reference is not None:
        resolved = shutil.which(raw_reference)
        if resolved is None:
            raise pytest.UsageError(f"reference binary not found: {raw_reference}")
        reference_binary = pathlib.Path(resolved).resolve()

    return SuiteConfig(
        wheel=wheel,
        sdist=sdist,
        interpreters=interpreters,
        reference_binary=reference_binary,
    )


@pytest.fixture(scope="session")
def wheel_artifact(suite_config: SuiteConfig) -> pathlib.Path:
    """Return the built wheel archive or skip wheel checks when absent."""
    if suite_config.wheel is None:
        pytest.skip("no --wheel-dir provided")
    return suite_config.wheel


@pytest.fixture(scope="session")
def wheel_archive(wheel_artifact: pathlib.Path) -> WheelArchive:
    """Return the built wheel archive's normalized entry inventory and core metadata."""
    with zipfile.ZipFile(wheel_artifact) as archive:
        entries = frozenset(archive.namelist())
        wheel_files = [entry for entry in entries if entry.endswith(".dist-info/WHEEL")]
        wheel_metadata = (
            archive.read(wheel_files[0]).decode("utf-8") if len(wheel_files) == 1 else ""
        )
        metadata_files = [entry for entry in entries if entry.endswith(".dist-info/METADATA")]
        dist_info = metadata_files[0].removesuffix("/METADATA") if len(metadata_files) == 1 else ""
        metadata = archive.read(metadata_files[0]).decode("utf-8") if dist_info else ""
    scripts = tuple(sorted(entry for entry in entries if ".data/scripts/" in entry))
    license_prefix = f"{dist_info}/licenses/"
    licenses = (
        frozenset(
            entry.removeprefix(license_prefix)
            for entry in entries
            if entry.startswith(license_prefix) and not entry.endswith("/")
        )
        if dist_info
        else frozenset()
    )
    return WheelArchive(
        entries=entries,
        script_entries=scripts,
        license_entries=licenses,
        wheel_metadata=wheel_metadata,
        metadata=metadata,
    )


@pytest.fixture(scope="session")
def reference_binary(suite_config: SuiteConfig) -> pathlib.Path:
    """Return the standalone reference binary or skip parity checks when absent."""
    if suite_config.reference_binary is None:
        pytest.skip("no --reference-binary provided")
    return suite_config.reference_binary


@pytest.fixture(scope="session")
def native_runner(
    reference_binary: pathlib.Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> NativeRunner:
    """Provide an isolated runner for the standalone native reference binary."""
    root = tmp_path_factory.mktemp("adfontes-native")
    xdg_dir = root / "xdg"
    xdg_dir.mkdir()
    return NativeRunner(binary=reference_binary, root=root, env=_isolated_env(xdg_dir))


@pytest.fixture(scope="session")
def sdist_artifact(suite_config: SuiteConfig) -> pathlib.Path:
    """Return the source distribution archive or skip sdist checks when absent."""
    if suite_config.sdist is None:
        pytest.skip("no --sdist-dir provided")
    return suite_config.sdist


@pytest.fixture(scope="session")
def installed_venv(
    interpreter: str,
    wheel_artifact: pathlib.Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> Venv:
    """Create an isolated venv for `interpreter` and install the built wheel once."""
    root = tmp_path_factory.mktemp("adfontes-wheel")
    venv = Venv.create(root, interpreter)
    venv.install(wheel_artifact)
    return venv


@pytest.fixture(scope="session")
def sdist_venv(
    suite_config: SuiteConfig,
    sdist_artifact: pathlib.Path,
    tmp_path_factory: pytest.TempPathFactory,
) -> Venv:
    """Build and install the source distribution with `--locked` in an isolated venv."""
    root = tmp_path_factory.mktemp("adfontes-sdist")
    venv = Venv.create(root, suite_config.interpreters[0])
    venv.install(sdist_artifact, extra_env={"MATURIN_PEP517_ARGS": "--locked"})
    return venv


def _resolve_interpreters(config: pytest.Config) -> tuple[str, ...]:
    """Return deduplicated interpreter specs from `--python` or the active executable."""
    raw_pythons = config.getoption("python_interpreters") or [sys.executable]
    return tuple(dict.fromkeys(raw_pythons))


def _isolated_env(xdg_dir: pathlib.Path) -> dict[str, str]:
    """Return a clean environment isolated from host Python and user config."""
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in {"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"}
    }
    env |= {"XDG_CONFIG_HOME": str(xdg_dir), "NO_COLOR": "1"}
    return env


def _single_match(directory: pathlib.Path, pattern: str) -> pathlib.Path:
    """Return the only file matching `pattern` in `directory`."""
    matches = sorted(directory.glob(pattern))
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one {pattern} in {directory}, found {matches}")
    return matches[0].resolve()


def _run_command(
    command: Sequence[str],
    *,
    cwd: pathlib.Path,
    env: Mapping[str, str],
    stdin: str | None = None,
) -> Outcome:
    """Run `command` to completion and capture its streams as text."""
    completed = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        input=stdin,
        stdin=None if stdin is not None else subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=TIMEOUT.total_seconds(),
        check=False,
    )
    return Outcome(completed.returncode, completed.stdout, completed.stderr)


def _run_with_closed_stdout(
    command: Sequence[str],
    *,
    cwd: pathlib.Path,
    env: Mapping[str, str],
    stdin: str | None = None,
) -> Outcome:
    """Run `command` with stdout connected to an already-closed pipe read end."""
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    try:
        completed = subprocess.run(
            command,
            cwd=cwd,
            env=env,
            input=stdin,
            stdin=None if stdin is not None else subprocess.DEVNULL,
            stdout=write_fd,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            timeout=TIMEOUT.total_seconds(),
            check=False,
        )
    finally:
        os.close(write_fd)
    return Outcome(completed.returncode, "", completed.stderr)


def _check_command(
    command: Sequence[str],
    *,
    cwd: pathlib.Path,
    env: Mapping[str, str],
    timeout: datetime.timedelta = TIMEOUT,
) -> None:
    """Run a setup command, raising with its output if it exits non-zero."""
    completed = subprocess.run(
        command,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout.total_seconds(),
        check=False,
    )
    if completed.returncode != 0:
        output = f"{completed.stdout}\n{completed.stderr}"
        raise RuntimeError(f"Expected {command} to succeed, got: {output}")
