-- Spambuntu : ce que les modules « contexte de l'expéditeur » et « IA » transmettent au service local d'analyse.
local rspamd_util = require "rspamd_util"
local ucl = require "ucl"
local sender = dofile("/etc/rspamd/spambuntu/sender_auth.lua")

local M = { MAX_DOCUMENT = 3 * 1024 * 1024 }   -- un document coupé serait illisible : il est transmis entier jusqu'à cette taille
local MAX_BODY = 1024 * 1024            -- un message plus gros est tronqué : son début suffit à l'analyse du texte

function M.is_internal(task)
  if task:get_user() then return true end
  local ip = task:get_from_ip()
  return ip and ip:is_valid() and ip:is_local() and true or false
end

-- Nouvelle analyse d'un message déjà reçu (signalement) : elle ne doit ni enrichir la base, ni rappeler le LLM.
function M.is_rescan(task)
  return task:get_request_header("X-Spambuntu-Rescan") ~= nil
end

-- Une pièce jointe que le service sait lire (PDF, bureautique, texte) : un IBAN peut s'y trouver.
function M.has_document(task)
  local good, found = pcall(function()
    for i, part in ipairs(task:get_parts() or {}) do
      if i > 100 then break end
      local ext = tostring(part:get_detected_ext() or ""):lower()
      if ext == "pdf" or ext == "docx" or ext == "xlsx" or ext == "odt" or ext == "ods" then return true end
    end
    return false
  end)
  return good and found
end

function M.body(task, limit)
  limit = limit or MAX_BODY
  local content = task:get_content()
  if #content > limit then
    local good, part = pcall(function() return content:span(1, limit) end)
    if good and part then return part end
    return tostring(content):sub(1, limit)
  end
  return content
end

-- Valeur sûre pour une option de symbole : elle finit dans un en-tête et dans le journal.
function M.option(text, limit)
  if type(text) ~= "string" then return "" end
  return (text:gsub("[%[%]{};,\r\n%c]", " "):sub(1, limit))
end

local function addr(list)
  local first = (list or {})[1]
  return (first and first.addr or ""):sub(1, 320)
end

function M.meta(task, limit)
  local symbols, rcpts = {}, {}
  for _, s in ipairs(task:get_symbols_all() or {}) do symbols[s.name] = tonumber(s.score) or 0 end
  for i, r in ipairs(task:get_recipients("smtp") or {}) do
    if i > 50 then break end
    rcpts[#rcpts + 1] = (r.addr or ""):sub(1, 320)
  end
  local ip = task:get_from_ip()
  local author = (task:get_from("mime") or {})[1] or {}      -- l'adresse que Rspamd authentifie : un autre analyseur peut en lire une autre
  local meta = {
    uid = tostring(task:get_uid() or ""), qid = tostring(task:get_queue_id() or ""), env_from = addr(task:get_from("smtp")), rcpts = rcpts,
    ip = (ip and ip:is_valid()) and tostring(ip) or "", country = tostring(task:get_mempool():get_variable("country") or ""),
    author = tostring(author.addr or ""):sub(1, 320), author_name = tostring(author.name or ""):sub(1, 200),
    symbols = symbols, internal = M.is_internal(task), authenticated = sender.authenticated(task), rescan = M.is_rescan(task), truncated = task:get_size() > (limit or MAX_BODY),
  }
  return tostring(rspamd_util.encode_base64(ucl.to_format(meta, "json-compact")))
end

return M
