
use clap::Parser;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "linpeas-rust",
    version,
    about = "Linux privilege escalation enumeration — port of linPEAS"
)]
pub struct CliArgs {
    /// Output directory
    #[arg(short = 'd', long, default_value = ".")]
    pub output_dir: String,

    /// Specific category to check
    #[arg(short = 'c', long)]
    pub category: Option<String>,

    /// Verbose
    #[arg(short = 'v', long)]
    pub verbose: bool,

    /// Skip network checks
    #[arg(long)]
    pub no_network: bool,

    /// Timeout in seconds
    #[arg(long, default_value_t = 10)]
    pub timeout: u64,

    /// Show summary only
    #[arg(long)]
    pub summary: bool,
}
