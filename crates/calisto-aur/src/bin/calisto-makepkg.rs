//! `calisto-makepkg`: paru's `--makepkg`, which runs every `makepkg` call in the build sandbox.

fn main() {
    let args = std::env::args_os().skip(1).collect();
    std::process::exit(calisto_aur::run_wrapper(args, &calisto_aur::Env::from_process()).into());
}
