// SPDX-License-Identifier: Apache-2.0

fn main() {
    println!("cargo::rustc-env=CONCLAVE_VERSION={}", version());
    println!(
        "cargo::rustc-env=CONCLAVE_BUILD_DATE={}",
        jiff::Timestamp::now().strftime("%Y-%m-%d")
    );
}

/// Get the commit hash and whether the project is dirty (uncommited changes).
fn version() -> String {
    let package = env!("CARGO_PKG_VERSION");
    let Some(git_dir) = git(&["rev-parse", "--git-dir"]) else {
        // No git checkout (a source tarball, say): report the version from Cargo.toml
        return package.to_string();
    };

    // Ensure changes to the git structure trigger a rebuild.
    let git_path = std::path::Path::new(&git_dir);
    for input in ["HEAD", "packed-refs", "refs/heads", "refs/tags"] {
        if git_path.join(input).exists() {
            println!("cargo::rerun-if-changed={git_dir}/{input}");
        }
    }

    let Some(hash) = git(&["rev-parse", "--short", "HEAD"]).filter(|h| !h.is_empty()) else {
        // A repository with no commit yet.
        return package.to_string();
    };

    // Tracked changes only
    let git_dirty_cmd = std::process::Command::new("git")
        .args(["describe", "--dirty"])
        .output()
        .ok();
    let git_dirty = git_dirty_cmd
        .as_ref()
        .and_then(|output| std::str::from_utf8(&output.stdout).ok().map(str::trim));
    let dirty = git_dirty.map(|d| d.contains("dirty")).unwrap_or(false);

    if dirty {
        format!("{package}+{hash}.dirty")
    } else {
        format!("{package}+{hash}")
    }
}

/// Run a git command, returning its trimmed stdout when it succeeds.
fn git(args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?.trim();
    Some(text.to_string())
}
