-- Bugwatch SDK — official Lua client (zero-dependency).
-- DSN: https://{public_key}@{host}/api/{project_id}
-- POST JSON to {base}/api/{project_id}/store/ with X-Bugwatch-Key.
-- Requires LuaSocket for network (graceful no-op if absent).

local bugwatch = {_VERSION = "0.1.0"}

-- Lua 5.1 compat: table.pack / table.unpack
if not table.pack then
  function table.pack(...)
    return {n = select("#", ...), ...}
  end
end
if not table.unpack then
  table.unpack = unpack
end

local MAX_BREADCRUMBS = 100
local NETWORK_TIMEOUT = 8
local PII_USER_KEYS = {email = true, ip_address = true, ip = true, username = true}

local config = {
  initialized = false,
  store_url = nil,
  public_key = nil,
  environment = nil,
  release = nil,
  sample_rate = 1.0,
  debug = false,
  allow_http = false,
}

local scope = {tags = {}, user = nil, breadcrumbs = {}}

local function log(msg)
  if config.debug then io.stderr:write("[bugwatch] " .. tostring(msg) .. "\n") end
end

local function now()
  return os.time()
end

local function iso_timestamp()
  return os.date("!%Y-%m-%dT%H:%M:%S.000Z")
end

local function event_id()
  -- 32 hex chars (uuid-v4-shaped without dashes; backend stores hex)
  local random = math.random
  local template = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
  return string.gsub(template, "x", function()
    local v = random(0, 15)
    return string.format("%x", v)
  end)
end

local function json_escape(s)
  s = tostring(s or "")
  s = s:gsub("\\", "\\\\"):gsub('"', '\\"'):gsub("\n", "\\n"):gsub("\r", "\\r"):gsub("\t", "\\t")
  s = s:gsub("[%c]", function(c) return string.format("\\u%04x", string.byte(c)) end)
  return s
end

local function json_value(v)
  local t = type(v)
  if t == "nil" then return "null"
  elseif t == "boolean" then return v and "true" or "false"
  elseif t == "number" then
    if v ~= v or v == math.huge or v == -math.huge then return "null" end
    if v == math.floor(v) then return string.format("%d", v) end
    return tostring(v)
  elseif t == "string" then return '"' .. json_escape(v) .. '"'
  elseif t == "table" then
    local is_array = (#v > 0)
    if is_array then
      local parts = {}
      for _, item in ipairs(v) do parts[#parts + 1] = json_value(item) end
      return "[" .. table.concat(parts, ",") .. "]"
    else
      local parts = {}
      for k, item in pairs(v) do
        parts[#parts + 1] = '"' .. json_escape(k) .. '":' .. json_value(item)
      end
      return "{" .. table.concat(parts, ",") .. "}"
    end
  end
  return "null"
end

-- DSN: https://key@host/api/{id}  ->  https://host/api/{id}/store/
function bugwatch.parse_dsn(dsn)
  if type(dsn) ~= "string" then return nil, "invalid DSN" end
  local scheme, rest = dsn:match("^(https?)://(.+)$")
  if not scheme then return nil, "invalid DSN: " .. tostring(dsn) end
  local key, host_path = rest:match("^([^@]+)@(.+)$")
  if not key or #key == 0 then return nil, "invalid DSN (missing key)" end
  local project_id = host_path:match("/(%d+)$")
  if not project_id then return nil, "invalid DSN (missing numeric project id)" end
  local base = host_path:sub(1, #host_path - #project_id - 1)
  if scheme == "http" and not config.allow_http then
    return nil, "insecure DSN (http) — set allow_http=true for dev"
  end
  return {
    store_url = scheme .. "://" .. base .. "/" .. project_id .. "/store/",
    public_key = key,
  }
end

function bugwatch.init(dsn, opts)
  if config.initialized then return nil, "already initialized" end
  opts = opts or {}
  config.allow_http = opts.allow_http == true
  local parsed, err = bugwatch.parse_dsn(dsn)
  if not parsed then return nil, err end
  config.store_url = parsed.store_url
  config.public_key = parsed.public_key
  config.environment = opts.environment
  config.release = opts.release
  if type(opts.sample_rate) == "number" then
    config.sample_rate = math.max(0, math.min(1, opts.sample_rate))
  end
  config.debug = opts.debug == true
  config.initialized = true
  return true
end

function bugwatch.is_initialized() return config.initialized end

function bugwatch.set_tag(key, value)
  scope.tags[key] = value
end

function bugwatch.set_user(id, extra)
  local user = {id = id}
  if type(extra) == "table" then
    for k, v in pairs(extra) do
      if not PII_USER_KEYS[k] then user[k] = v end
    end
  end
  scope.user = user
end

function bugwatch.add_breadcrumb(crumb)
  crumb = crumb or {}
  crumb.timestamp = crumb.timestamp or now()
  scope.breadcrumbs[#scope.breadcrumbs + 1] = crumb
  if #scope.breadcrumbs > MAX_BREADCRUMBS then
    table.remove(scope.breadcrumbs, 1)
  end
end

function bugwatch.clear_scope()
  scope.tags = {}
  scope.user = nil
  scope.breadcrumbs = {}
end

local function post_event(store_url, key, body)
  local ok, http = pcall(require, "socket.http")
  local ltn12_ok, ltn12 = pcall(require, "ltn12")
  if not ok then
    log("luasocket unavailable; event dropped")
    return nil, "luasocket not available"
  end
  local https_ok, https = pcall(require, "ssl.https")
  local sender = store_url:find("^https") and https_ok and https or http
  if store_url:find("^https") and not https_ok then
    log("luasec (ssl.https) unavailable; event dropped")
    return nil, "https requires luasec"
  end
  local res, status = sender.request({
    url = store_url,
    method = "POST",
    headers = {
      ["X-Bugwatch-Key"] = key,
      ["Content-Type"] = "application/json",
      ["Content-Length"] = tostring(#body),
      ["User-Agent"] = "bugwatch-lua/" .. bugwatch._VERSION,
    },
    source = ltn12.source.string(body),
    sink = ltn12.sink.null(),
  })
  log("send result: res=" .. tostring(res) .. " status=" .. tostring(status))
  -- status 2xx = success; failures are never fatal to the host app
  return res, status
end

local function capture_event(message, level, exc_type, exc_value)
  if not config.initialized then return nil end
  if math.random() > config.sample_rate then return nil end
  local id = event_id()
  local payload = {
    event_id = id,
    timestamp = iso_timestamp(),
    platform = "lua",
    level = level,
    message = message,
    sdk = {name = "bugwatch-lua", version = bugwatch._VERSION},
  }
  if exc_type then
    payload.exception = {
      type = exc_type,
      value = exc_value or "",
      stacktrace = {frames = {}},
    }
  end
  if config.environment then payload.environment = config.environment end
  if config.release then payload.release = config.release end
  if next(scope.tags) then payload.tags = scope.tags end
  if scope.user then payload.user = scope.user end
  if #scope.breadcrumbs > 0 then payload.breadcrumbs = scope.breadcrumbs end

  local body = json_value(payload)
  local ok, err = pcall(post_event, config.store_url, config.public_key, body)
  if not ok then log("send error: " .. tostring(err)) end
  return id
end

function bugwatch.capture_message(message, level)
  return capture_event(tostring(message or ""), level or "error", nil, nil)
end

function bugwatch.capture_exception(err_obj, level)
  local exc_type = "error"
  local value = tostring(err_obj or "unknown error")
  if type(err_obj) == "table" and err_obj.type then
    exc_type = tostring(err_obj.type)
    value = tostring(err_obj.value or err_obj.message or "")
  end
  return capture_event(exc_type .. ": " .. value, level or "error", exc_type, value)
end

-- Wrap a function so any runtime error is captured then re-raised.
function bugwatch.capture_fn(fn)
  return function(...)
    local args = {...}
    local results = table.pack(pcall(function() return fn(table.unpack(args)) end))
    if not results[1] then
      bugwatch.capture_exception(results[2])
      error(results[2], 0)
    end
    return table.unpack(results, 2, results.n)
  end
end

function bugwatch.flush()
  -- sends are synchronous in Lua (no threads); nothing to wait on
end

return bugwatch
