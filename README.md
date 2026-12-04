# Cyber Armor agents

Official Cyber Armor Agent packages: Windows, OpenWrt and future platforms. This repository holds **releases only**: no source code.

## Releases

Each platform and version is one immutable GitHub release, tagged `<platform>-agent-<version>`, for example `windows-agent-0.4.0-dev.12`. Every release carries:

| Asset | Purpose |
|---|---|
| The package (`.msi`, `.apk`, …) and the Agent executable | What you install |
| `SHA256SUMS` | Checksums of every asset |
| Build evidence (`*.json`) | Source commit, build run and digests |
| `LICENSE.txt` | The Cyber Armor Agent binary license |
| `THIRD-PARTY-NOTICES.txt` | Licenses of the third-party components inside the Agent |

Development builds are marked *pre-release* and are not production-signed. Windows may show a SmartScreen warning for them.

## Installing

Use the install command shown by your Cyber Armor workspace (**Devices → Add device**). It downloads the package from here and verifies its SHA-256 before installing. A device joins only with a token from your workspace: downloading a package grants nothing.

To check a manual download:

```
sha256sum -c SHA256SUMS --ignore-missing          # Linux/macOS
Get-FileHash .\<file> -Algorithm SHA256            # Windows: compare with SHA256SUMS
```

## License

The Agent is proprietary software under [LICENSE](LICENSE). Third-party components are under their own licenses; see each release's `THIRD-PARTY-NOTICES.txt`.

## Security

See [SECURITY.md](SECURITY.md).
