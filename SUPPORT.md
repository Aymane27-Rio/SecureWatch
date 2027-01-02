# Getting help with SecureWatch

Start with the [README](README.md) for installation, scans, the optional
dashboard, and report storage. The [0.5.0 release notes](https://github.com/Aymane27-Rio/SecureWatch/releases/tag/v0.5.0)
describe the supported scope and known limits.

For an installed CLI, `securewatch --version` and `sudo securewatch doctor` can
help identify the environment. `doctor` is read-only. An unavailable optional
check is a coverage gap to review, even when the scan exits successfully.

Use the [issue chooser](https://github.com/Aymane27-Rio/SecureWatch/issues/new/choose)
for reproducible bugs, feature requests, and general feedback. Include the
version, Linux distribution, installation method, steps, expected result, and
a short redacted diagnostic. Do not upload full reports, configuration files,
API keys, or credentials. Maintainers review community reports as time permits;
there is no guaranteed support response time.

For a suspected security vulnerability, use the private route in
[SECURITY.md](SECURITY.md). To propose a code or documentation change, see
[CONTRIBUTING.md](CONTRIBUTING.md).
