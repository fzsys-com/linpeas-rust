
use clap::Parser;
use linpeas_rust::cli::CliArgs;
use linpeas_rust::checks::run_all_checks;
use linpeas_rust::output::{format_json, format_plain, format_summary};

fn main() -> anyhow::Result<()> {
    let args = CliArgs::parse();
    
    let results = run_all_checks(
        &args.output_dir,
        args.verbose,
        args.no_network,
    );
    
    let found: Vec<_> = results.iter().filter(|r| r.found).collect();
    
    if !args.summary {
        for r in &found {
            if args.verbose || r.severity == "Critical" || r.severity == "High" {
                if args.verbose {
                    println!("{}", format_plain(r));
                } else {
                    println!("[{}] {} | {}", r.severity, r.name, r.detail);
                }
            }
        }
    }
    
    println!("{}", format_summary(&results));
    
    // Save full output
    let output_file = format!("{}/linpeas_results.json", args.output_dir);
    let json_output: Vec<String> = found.iter().map(|r| format_json(r)).collect();
    std::fs::write(&output_file, json_output.join("\n") + "\n")?;
    
    Ok(())
}
