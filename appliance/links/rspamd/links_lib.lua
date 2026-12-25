-- Spambuntu : fonctions communes aux modules « liens » (configuration, description du message pour le service local).
local ucl = require "ucl"
local rspamd_util = require "rspamd_util"
local sender = dofile("/etc/rspamd/spambuntu/sender_auth.lua")

local M = { CONF = "/etc/rspamd/local.d/spambuntu-links.json", BASE = "http://127.0.0.1:11343" }

function M.load()
  local parser = ucl.parser()
  if not parser:parse_file(M.CONF) then return nil end
  local conf = parser:get_object()
  return type(conf) == "table" and conf or nil
end

function M.is_internal(task)
  if task:get_user() then return true end
  local ip = task:get_from_ip()
  return ip and ip:is_valid() and ip:is_local() and true or false
end

local function first(list) return (list and list[1] and list[1].addr or ""):sub(1, 320) end

-- Description du message, en JSON encodé en base64 (un en-tête HTTP) : jamais de contenu, tailles bornées.
function M.meta(task, extra)
  local symbols, fresh, rcpts, room = {}, {}, {}, 16000             -- au-delà de 64 Ko d'en-tête HTTP, le service refuserait la demande
  for _, sym in ipairs(task:get_symbols_all() or {}) do
    if #symbols < 400 then symbols[#symbols + 1] = sym.name end
    if (sym.name:find("FRESH", 1, true) or sym.name:find("NEW_DOMAIN", 1, true)) and not sym.name:find("SPAMBUNTU_URL_", 1, true) then
      for _, opt in ipairs(sym.options or {}) do
        local domain = tostring(opt):lower():match("([%w-]+%.[%w.-]+)")
        if domain and #fresh < 50 then fresh[#fresh + 1] = domain:sub(1, 253) end
      end
    end
  end
  for _, r in ipairs(task:get_recipients("smtp") or {}) do
    if #rcpts < 300 and r.addr and r.addr ~= "" and room > 0 then rcpts[#rcpts + 1] = r.addr; room = room - #r.addr end
  end
  local data = {
    qid = tostring(task:get_queue_id() or ""), mid = tostring(task:get_message_id() or ""):sub(1, 400), internal = M.is_internal(task), authenticated = sender.authenticated(task),
    from = first(task:get_from("mime")) ~= "" and first(task:get_from("mime")) or first(task:get_from("smtp")),
    rcpts = rcpts, symbols = symbols, new_domains = fresh,
  }
  for k, v in pairs(extra or {}) do data[k] = v end
  return tostring(rspamd_util.encode_base64(ucl.to_format(data, "json-compact")))
end

function M.parse(text)
  local parser = ucl.parser()
  if not parser:parse_string(tostring(text)) then return nil end
  local res = parser:get_object()
  return type(res) == "table" and res.ok and res or nil
end

return M
