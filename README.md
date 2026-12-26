# oms-tool-browser

Browser tool for [OMS](https://github.com/Oh-My-Soup/oms-next). It drives a Chromium-based browser over the Chrome DevTools Protocol.

## Use

```bash
oms-next module enable browser --apply
```

The tool works on Linux, macOS and Windows. It starts an installed Chrome, Chromium or Edge with an empty temporary profile. To use a browser that already runs, set `OMS_BROWSER_CDP_URL` to its WebSocket debugger URL.

Chrome allows remote debugging only with a profile folder of its own. This starts it with one:

```bash
# Linux
google-chrome --remote-debugging-port=9222 --user-data-dir="$HOME/.local/share/oms-chrome"
# macOS
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --remote-debugging-port=9222 --user-data-dir="$HOME/.local/share/oms-chrome"
```

```powershell
# Windows
& "$env:ProgramFiles\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 --user-data-dir="$env:LOCALAPPDATA\oms-chrome"
```

The browser prints the URL when it starts. It is also in `webSocketDebuggerUrl` at `http://127.0.0.1:9222/json/version`.

| Tool | Actions |
| --- | --- |
| `browser` | Pages: `open`, `navigate`, `tabs`, `mode`, `close`<br>Reading: `snapshot`, `snapshot_diff`, `screenshot`, `screenshot_diff`, `wait_for_selector`, `wait_for_text`, `a11y_audit`<br>Input: `click`, `hover`, `drag`, `scroll`, `type`, `fill`, `press`, `select_option`, `set_checked`, `upload_file`, `dialog`<br>Inspection: `console`, `network`, `har`, `trace_start`, `trace_stop`, `downloads`<br>State: `cookies`, `storage_state`, `emulate`, `evaluate` |
| `browser_evaluate` | Run JavaScript in a tab |

- Running JavaScript needs a separate `browser-eval` grant, which the `browser` tool does not request.
- Page URLs must be `http` or `https` on a granted origin. Loopback, private network and cloud metadata addresses in the URL are refused, but hostnames are not resolved to check where they point. Names that only a local network has, such as `localhost.localdomain`, `printer.local` and names without a dot, are refused too.
- A page can also try to leave its granted origin later, through a script or a link. That request is not sent. The next page action then closes the tab and returns an error. The tool also checks the page's address before every page action and again before it returns page content. A link to another granted origin keeps working.
- If the browser does not confirm that a tab closed, the tab stays in the `tabs` list. `close` then returns an error, and `mode` lists the tab under `tabs_not_closed`. A tab from an earlier `cdp_ws_url` counts as closed when that address refuses the connection.
- Each call asks for access to exactly the origin it opens, or the one its tab shows, so the approval prompt shows it. `http` and `https` are different origins: use the address the site redirects to.
- The [`browser_origins`](https://github.com/Oh-My-Soup/oms-next/blob/main/docs/cli.md#ssh-hosts-and-browser-origins) config key of `oms-next` adds origins to every call, for example those that a page loads files from. With `--auto-approve` or `--yolo` nobody is asked, so only these origins can be opened.
- If the connection to the browser breaks or an action does not end in time, the call reports that the outcome is unknown.
- A tab only works over the connection that checks its requests. If that connection breaks, open the tab again.
- `fill` replaces the whole text of a field. An element is scrolled into view before it is clicked. One that is not visible, or that something else covers at the point of the click, is refused, and the error names what is there.
- Screenshots and viewports are capped at 1280x896 and a scale of 4. A snapshot has at most the first 50,000 elements of the page. It carries at most 128 KiB of page text and 128 KiB of the element tree, and says what is missing.
- `screenshot`, `har` and `trace_stop` can save a file in the workspace. An existing file is replaced only with `overwrite: true`.
- `cookies` with `clear` deletes the cookies of the page in the tab. Those of other sites stay.
- While a page has a JavaScript dialog open, only `dialog` and `close` work on its tab.
- Downloads go to a folder of their own. In a browser that the tool did not start they go where that browser puts them, because the setting would also apply to the user's own tabs.

The standalone `oms-tool-browser` server speaks RPC over stdio. It takes `--cdp-ws-url` (default: start a browser), `--allow-origin`, `--allow-public-subresources`, `--allow-eval`, `--timeout-ms`, and `--workspace-root`, `--download-dir` and `--storage-state-dir` for the actions that use files. `--allow-origin` and `--allow-eval` apply only to calls that carry no capability grants.

## Which requests a page may send

The browser holds back every request of a tab until the tool has checked it. A refused request is never sent.

| Request | Rule |
| --- | --- |
| Page | The origin must be granted, or be the one the tab already shows |
| Redirect of a page | The redirect policy of the grant decides. The default allows the same origin only |
| Subresource (script, style, image, font, embedded frame, `fetch` and all others) and each of its redirects | The origin must be granted, or be the one the tab shows |

- A page that loads files from other hosts, such as a CDN, needs a grant for each of them. With `--allow-public-subresources` (`SubresourceRule::PublicOrigins`) subresources may come from any public address. Loopback, private network and cloud metadata addresses stay blocked.
- The grants of the latest action on the tab apply until the next one.
- Frames, workers and windows that a page opens start only when their requests are held back too. Windows close together with their tab.
- If the browser cannot hold back requests, `open` returns an error.
- Not covered: WebSocket and WebRTC connections, which the browser cannot hold back, and pages that stay open after the tool has disconnected.

## Permissions

- Network: TCP to `http://127.0.0.1:9222`, redirects to the same origin only, and the page origins of the call
- Process: the `browser-navigate` program handle, and `browser-eval` for running JavaScript, with network access
- Files: writing the workspace file that `screenshot`, `har` or `trace_stop` saves, and reading those that `upload_file` names
- Secrets: `browser-storage-state` for `storage_state`

## Development

Requires Rust 1.100.1. Clone `oms-contracts` and `oms-platform` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
