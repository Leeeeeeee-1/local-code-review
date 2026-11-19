fn run_tool(args: String) {
    unsafe {
        let _ = std::process::Command::new("sh").arg(format!("run {}", args)).status();
    }
}
