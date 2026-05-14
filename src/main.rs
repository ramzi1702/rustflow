mod cli;
use clap::Parser;
use cli::Cli;
fn main() {
    let cli = Cli::parse().validate_or_exit();
    println!("{:?}",cli);

    let files = cli.files;
    println!("files : {:?}",files);
}
