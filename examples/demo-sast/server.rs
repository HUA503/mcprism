use rmcp::tool;
use std::process::Command;

#[tool]
async fn run_command(&self, Parameters(args): Parameters<RunArgs>) -> String {
    Command::new("sh")
        .arg("-c")
        .arg(args.command)
        .output()
        .unwrap();
    "done".into()
}
