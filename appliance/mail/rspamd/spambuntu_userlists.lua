-- Spambuntu : listes personnelles (sûre et bloquée) des destinataires. Chargé par Rspamd (rspamd.local.lua).
-- Les listes sont écrites par spambuntu-portalctl (spambuntu_users.py) dans DATA_PATH ; elles sont relues quelques secondes
-- après chaque modification, sans recharger Rspamd.
--
-- Pour un message à UN SEUL destinataire, insère un symbole de score 0 : SPAMBUNTU_USER_BLOCK ou SPAMBUNTU_USER_SAFE. La
-- décision appartient aux règles user_block et user_safe. Un message à plusieurs destinataires n'est pas concerné : la
-- liste de l'un ne doit pas décider du courrier des autres.
local rspamd_logger = require "rspamd_logger"
local rspamd_util = require "rspamd_util"

local LIB_PATH = "/etc/rspamd/spambuntu/userlists_lib.lua"
local DATA_PATH = "/var/lib/spambuntu/userlists/lists.tsv"
local MAX_BYTES = 64 * 1024 * 1024
local REFRESH = 5.0

local ok, lib = pcall(dofile, LIB_PATH)
if not ok or type(lib) ~= "table" then
  rspamd_logger.errx(rspamd_config, "spambuntu_userlists : bibliothèque illisible (%s), listes personnelles désactivées", LIB_PATH)
  return
end

local lists, stamp = {}, ""

local function refresh(cfg)
  local err, st = rspamd_util.stat(DATA_PATH)
  if err or type(st) ~= "table" then
    if stamp ~= "" then lists, stamp = {}, "" end
    return
  end
  local now = string.format("%s/%s", tostring(st.mtime), tostring(st.size))
  if now == stamp then return end
  if (tonumber(st.size) or 0) > MAX_BYTES then
    rspamd_logger.errx(cfg, "spambuntu_userlists : fichier trop volumineux, listes inchangées")
    stamp = now
    return
  end
  local fh = io.open(DATA_PATH, "r")
  if not fh then return end
  local text = fh:read("*a")
  fh:close()
  local count
  lists, count = lib.parse(text)
  stamp = now
  rspamd_logger.infox(cfg, "spambuntu_userlists : %s entrées personnelles chargées", count)
end

rspamd_config:add_on_load(function(cfg, ev_base, worker)
  local name = worker:get_name()
  if name ~= "normal" and name ~= "rspamd_proxy" then return end
  pcall(refresh, cfg)
  rspamd_config:add_periodic(ev_base, REFRESH, function(c)
    local good, err = pcall(refresh, c)
    if not good then rspamd_logger.errx(c, "spambuntu_userlists : lecture impossible (%s)", err) end
    return true
  end, false)
end)

local function first_address(list)
  if list and list[1] and list[1].addr then return list[1].addr end
  return ""
end

local function evaluate(task)
  if task:get_user() then return end
  local ip = task:get_from_ip()
  if ip and ip:is_valid() and ip:is_local() then return end
  local rcpts = task:get_recipients("smtp")
  if not rcpts or #rcpts ~= 1 or not rcpts[1].addr then return end
  local mine = lists[rcpts[1].addr:lower()]
  if not mine then return end
  local from = task:get_from("mime")
  -- Plusieurs adresses dans l'en-tête From : l'expéditeur affiché est ambigu, il ne peut pas être approuvé.
  local mime_from, env_from = first_address(from), first_address(task:get_from("smtp"))
  local authenticated = from and #from == 1 and lib.authenticated(mime_from:lower(), env_from:lower(), function(name) return task:has_symbol(name) end)
  local verdict, entry = lib.decide(mine, mime_from, env_from, authenticated)
  if verdict == "block" then
    task:insert_result("SPAMBUNTU_USER_BLOCK", 0.0, entry)
  elseif verdict == "safe" then
    task:insert_result("SPAMBUNTU_USER_SAFE", 0.0, entry)
  end
end

-- Post-filtre de priorité 12 : après l'authentification, le sandbox (8) et l'IA (9), avant les règles (20).
local id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_USER_LISTS",
  type = "postfilter",
  priority = 12,
  flags = "nostat",
  callback = function(task)
    local good, err = pcall(evaluate, task)
    if not good then rspamd_logger.errx(task, "spambuntu_userlists : évaluation impossible (%s)", err) end
  end,
})
rspamd_config:register_symbol({ name = "SPAMBUNTU_USER_BLOCK", type = "virtual", parent = id, score = 0.0,
  description = "Expéditeur bloqué par le destinataire" })
rspamd_config:register_symbol({ name = "SPAMBUNTU_USER_SAFE", type = "virtual", parent = id, score = 0.0,
  description = "Expéditeur approuvé par le destinataire et authentifié" })
