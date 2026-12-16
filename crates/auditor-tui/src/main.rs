//! Interactive Ratatui gatekeeper and CLI entry point for supply-chain-auditor.
mod cli;

use clap::Parser;

fn main() {
    let args = cli::Cli::parse();
    println!(
        "supply-chain-auditor v{} | cmd={} | mode={:?} | dry_run={} | json={} | theme={:?} | no_color={}",
        auditor_core::core_version(),
        args.command_label(),
        args.resolve_mode(),
        args.dry_run,
        args.json,
        args.theme,
        args.no_color,
    );
}
