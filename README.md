# oms-tool-browser

Browser tool for [OMS](https://github.com/Oh-My-Soup/oms-next). It drives an already running browser over the Chrome DevTools Protocol.

## Use

```bash
oms-next module enable browser --apply
```

The tool does not launch a browser. Start a Chromium-based browser with remote debugging enabled, then set `OMS_BROWSER_CDP_URL` to its WebSocket debugger URL. `oms-next` skips the tool if the variable is unset.

| Tool | Actions | Available in |
| --- | --- | --- |
| `browser` | `open`, `navigate`, `snapshot`, `click`, `type`, `fill`, `press`, `evaluate`, `screenshot`, `tabs`, `mode`, `close` | `oms-next` and the standalone server |
| `browser_evaluate` | Run JavaScript in a tab | Standalone server only |

- Running JavaScript needs a separate `browser-eval` grant, which the `browser` tool does not request.
- Page URLs must be `http` or `https` on a granted origin. Loopback, private network and cloud metadata addresses in the URL are refused, but hostnames are not resolved to check where they point.
- `oms-next` currently grants no web origins to this tool, so `open` with a URL and `navigate` are refused there.
- Screenshots and viewports are capped at 1280x896.

The standalone `oms-tool-browser` server speaks RPC over stdio. It takes `--cdp-ws-url` (default `ws://127.0.0.1:9222/devtools/browser`), `--allow-origin`, `--allow-eval` and `--timeout-ms`. `--allow-origin` and `--allow-eval` apply only to calls that carry no capability grants.

## Permissions

- Network: TCP to `http://127.0.0.1:9222`, redirects to the same origin only
- Process: the `browser-eval` program handle, with network access

## Development

Requires Rust 1.100.1. Clone `oms-contracts` and `oms-engine` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
