//! `CPython` `abi3-py310` extension entrypoint delegating CLI execution to [`adfontes::cli`].

use std::ffi::OsString;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use pyo3::exceptions::PyKeyboardInterrupt;
use pyo3::prelude::*;

/// Registers the internal `_adfontes` native extension module.
#[pymodule(name = "_adfontes")]
fn adfontes_module(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(run_cli, module)?)?;
    Ok(())
}

/// Executes the `adfontes` CLI from `args` (`args[0]` is the program name), releasing the
/// Python GIL during execution while polling pending Python signals on cooperative cancellation
/// boundaries inside Rust.
///
/// `SIGINT` (`KeyboardInterrupt`) cancels cooperatively so Rust commits its output and returns its
/// exit code, and late `KeyboardInterrupt` signals arriving after Rust returns are drained so
/// Python never raises a traceback disagreeing with flushed output. Any non-`KeyboardInterrupt`
/// signal exception cancels Rust cleanly and propagates back to Python.
#[pyfunction]
fn run_cli(py: Python<'_>, args: Vec<OsString>) -> PyResult<u8> {
    let interrupted = AtomicBool::new(false);
    let signal_error = OnceLock::new();
    let exit_code = py.detach(|| {
        adfontes::cli::run_from_args_with_interrupt(args, || {
            if interrupted.load(Ordering::Relaxed) {
                return true;
            }
            Python::attach(|attached_py| match attached_py.check_signals() {
                Ok(()) => false,
                Err(error) => {
                    interrupted.store(true, Ordering::Relaxed);
                    if !error.is_instance_of::<PyKeyboardInterrupt>(attached_py) {
                        let _ = signal_error.set(error);
                    }
                    true
                }
            })
        })
    });
    if let Some(error) = signal_error.into_inner() {
        return Err(error);
    }
    match py.check_signals() {
        Ok(()) => Ok(exit_code),
        Err(error) if error.is_instance_of::<PyKeyboardInterrupt>(py) => Ok(exit_code),
        Err(error) => Err(error),
    }
}
