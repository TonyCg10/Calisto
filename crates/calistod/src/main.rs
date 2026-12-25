//! The `calistod` binary: parses flags and hands over to the service.

fn main() {
    let options = match calistod::daemon::parse_args(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("calistod: {message}");
            std::process::exit(2);
        }
    };
    std::process::exit(calistod::daemon::run(&options));
}
