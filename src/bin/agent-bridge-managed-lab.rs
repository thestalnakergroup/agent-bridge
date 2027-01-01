//! Explicitly isolated synthetic managed-mode lab binary. Not in production image.
use agent_bridge::managed_lab::LabConfig;
use std::process::ExitCode;

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("managed lab failed")));
    let Ok(config) = LabConfig::load() else {
        eprintln!("managed lab configuration rejected");
        return ExitCode::FAILURE;
    };
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };
    match runtime.block_on(config.serve()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("managed lab listener failed");
            ExitCode::FAILURE
        }
    }
}
