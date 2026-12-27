#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    if let Err(err) = ocu_sys::iopolicy::disable_dataless_materialization() {
        eprintln!(
            "open-clean-up-gui: failed to enforce dataless file protection (I1): {err}"
        );
        return ExitCode::FAILURE;
    }
    let _ = ocu_sys::iopolicy::raise_nofile_limit(4096);
    ExitCode::SUCCESS
}
