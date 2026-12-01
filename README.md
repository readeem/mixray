<div align="center">

<h1>
  <img src="assets/logo.svg" alt="" height="32">
  mixray
</h1>

[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) with an embedded [XTLS/Xray-core](https://github.com/XTLS/Xray-core) outbound engine in a single binary.

</div>

## What It Is

`mixray` keeps mihomo's YAML configuration, routing engine, DNS, TUN/inbounds, and controller API, while embedding Xray-core directly in-process for outbound protocols:

- **Dual outbound engines:** routes supported protocols through native Xray-core (`engine: xray`, default) or mihomo (`engine: mihomo`), with `dialer-proxy` chaining and seamless config reloads.
- **Standalone cross-platform binary:** built with gVisor TUN support and no external runtime dependencies (Linux, macOS, Windows).

## Development

Requires [mise](https://mise.jdx.dev/) (pins Go and `govulncheck`):

```bash
mise install
mise run check          # Vet, cross-compile check, and test
mise run build          # Build linux/windows/darwin release archives into dist/
```

## License & Attribution

Licensed under the [GNU General Public License v3.0](LICENSE).
Built downstream from [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) (GPL-3.0) with embedded [XTLS/Xray-core](https://github.com/XTLS/Xray-core) (MPL-2.0). `mixray` is an independent project and is not affiliated with MetaCubeX or Project X.

[The project icon](assets/logo.svg) is Readeem's personal logo and is subject to separate proprietary terms. © 2026 Readeem. All rights reserved.
