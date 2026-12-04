//! The `verifiable-encryption` command line: a teaching example with whole numbers.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["example"] => match verifiable_encryption::example::lines() {
            Ok(lines) => {
                for line in lines {
                    println!("{line}");
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("verifiable-encryption: {error}");
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("usage: verifiable-encryption example");
            ExitCode::FAILURE
        }
    }
}
