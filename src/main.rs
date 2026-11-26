//! sigtool - sign tar archives in place with ed25519.
//!
//! A signed archive is the original file with the signature appended:
//!
//!   [ original tar bytes ][ 64 byte ed25519 signature ][ 4 byte magic "STSG" ]
//!
//! The archive stays a normal file; extracting strips the trailer and hands the
//! original bytes to the system `tar`.

mod archive;
mod keys;
mod paths;
mod trust;

#[cfg(test)]
mod tests;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about = "Sign and verify tar archives with ed25519")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new signing key in ~/.sigtool/keys
    Genkey {
        /// Overwrite an existing key
        #[arg(long)]
        force: bool,
    },
    /// Manage your own public key
    Pubkey {
        #[command(subcommand)]
        command: PubkeyCommand,
    },
    /// Manage trusted public keys in ~/.sigtool/trust
    Trust {
        #[command(subcommand)]
        command: TrustCommand,
    },
    /// Append a signature to a tar archive (modifies the file in place)
    Sign { file: PathBuf },
    /// Check the signature of an archive against the trust store
    Verify { file: PathBuf },
    /// Verify an archive and extract it into the current directory
    Extract { file: PathBuf },
}

#[derive(Subcommand)]
enum PubkeyCommand {
    /// Print your public key as hex
    Show,
}

#[derive(Subcommand)]
enum TrustCommand {
    /// Trust a public key under the given name
    Add { name: String, pubkey: String },
    /// Remove a trusted key by name
    Remove { name: String },
    /// List all trusted keys
    List,
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Genkey { force } => keys::generate(force),
        Command::Pubkey {
            command: PubkeyCommand::Show,
        } => keys::show_public(),
        Command::Trust { command } => match command {
            TrustCommand::Add { name, pubkey } => trust::add(&name, &pubkey),
            TrustCommand::Remove { name } => trust::remove(&name),
            TrustCommand::List => trust::list(),
        },
        Command::Sign { file } => archive::sign(&file),
        Command::Verify { file } => archive::verify(&file).map(|name| {
            println!("valid signature from '{name}'");
        }),
        Command::Extract { file } => archive::extract(&file),
    }
}
