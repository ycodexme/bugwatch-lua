# bugwatch (Lua)

Official Lua SDK for [Bugwatch](https://bugwatch.roomylabs.com) error tracking. Single file, zero-dependency (LuaSocket + LuaSec for network).

## Install

Copy `bugwatch/init.lua` into your project (or add the folder to `package.path`):

```lua
package.path = "path/to/?.lua;" .. package.path
local bugwatch = require("bugwatch.init")
```

Requires: [LuaSocket](https://lunarmage.github.io/luasocket/) (`socket.http`) and [LuaSec](https://github.com/lunarmage/luasec) (`ssl.https`) for HTTPS.

## Quickstart

```lua
local bugwatch = require("bugwatch.init")

math.randomseed(os.time())  -- recommended for unique event ids

bugwatch.init("https://bw-YOUR_KEY@bugwatch-api.querymindx.tech/api/1", {
  environment = "production",
  release = "1.0.0",
})

-- Capture a message
bugwatch.capture_message("Payment confirmed", "info")

-- Capture an exception (from pcall / xpcall)
local ok, err = pcall(function() error("boom") end)
if not ok then
  bugwatch.capture_exception(err)
end

-- Or wrap a function: any error is captured then re-raised
local safe = bugwatch.capture_fn(function()
  error("captured and re-raised")
end)

bugwatch.flush()  -- sends are synchronous; nothing to wait on
```

## API

| Function | Description |
|---|---|
| `init(dsn, opts)` | Initialize with DSN + `environment`, `release`, `sample_rate`, `debug`, `allow_http` |
| `capture_message(msg, level)` | Capture a message; returns client-generated event id |
| `capture_exception(err)` | Capture an error object/string (or `{type=, value=}`) |
| `capture_fn(fn)` | Wrap a function — errors are captured then re-raised |
| `set_tag(key, value)` | Attach a tag to all subsequent events |
| `set_user(id, extra)` | Set user context (PII fields stripped) |
| `add_breadcrumb({message=, category=})` | Add a breadcrumb (capped at 100) |
| `clear_scope()` | Clear tags, user, breadcrumbs |
| `flush()` | No-op (sends are synchronous) |
| `is_initialized()` | Check init state |

## Behavior

- **HTTPS enforced** — `http://` DSNs are rejected unless `allow_http = true` (dev only)
- **PII stripped** — `email`, `ip_address`, `ip`, `username` never leave the host
- **Never fatal** — network failures are swallowed; your app keeps running
- **Synchronous send** — each capture posts inline (Lua has no threads); `flush()` is a no-op
- **Lua 5.1 / 5.3+ compatible** — `table.pack`/`unpack` shims included
- **Seed `math.random`** — call `math.randomseed(os.time())` for unique event ids

## DSN format

```
https://{public_key}@{host}/api/{project_id}
```

The public key is sent as the `X-Bugwatch-Key` header. Find it in **Settings → API keys**.

## Tests

```bash
lua5.3 tests/run.lua   # 10/10
lua5.1 tests/run.lua   # 10/10
```

## License

MIT — see [LICENSE](LICENSE).
