# Working on ddcd

- Keep the service scoped to authenticated actions defined in the local configuration. Execute the configured program directly with its fixed argument list.
- Require the configured display UUID and interface IPv4 address before binding and before invoking the command. Treat a failed probe as an unavailable display.
- Never log bearer tokens or private-key contents. Keep machine-specific configuration and key files out of version control.
- Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` before handing off changes. Test display gating and the display command on the target Mac when available.
