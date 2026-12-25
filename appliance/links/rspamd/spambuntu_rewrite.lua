-- Spambuntu : réécriture du message livré (liens protégés, bannière, objet, pièces retirées, mention légale), en un seul passage.
--
-- Post-filtre 30 : après les règles (20) et la rétention du sandbox (25). Les règles posent un « pré-résultat » qui arrête les
-- post-filtres suivants ; « ignore_passthrough » est donc indispensable ici. Le nouveau corps part au milter par task:set_message,
-- les en-têtes principaux par set_milter_reply. Service absent, lent ou en erreur : le message est livré tel quel (seule exception :
-- une pièce à retirer ; le message est alors différé, voir plus bas).
--
-- Demandes des autres modules (variables du message) : spambuntu_strip (liste JSON de SHA-256), spambuntu_banner, spambuntu_subject_prefix.
local rspamd_http = require "rspamd_http"
local rspamd_logger = require "rspamd_logger"
local ucl = require "ucl"

local MARK = "X-Spambuntu-Rewrite"
local HOLD_FOLDER = "analyse"                 -- quarantaine provisoire du sandbox : le message sera livré si l'analyse est bonne

local ok, lib = pcall(dofile, "/etc/rspamd/spambuntu/links_lib.lua")
if not ok then
  rspamd_logger.errx(rspamd_config, "spambuntu_rewrite : bibliothèque illisible, réécriture désactivée")
  return
end
local conf = lib.load() or {}
local DELIVERED = { ["no action"] = true, ["add header"] = true, ["rewrite subject"] = true, ["greylist"] = true }

local function variable(task, name)
  local value = task:get_mempool():get_variable(name)
  return type(value) == "string" and value ~= "" and value or nil
end

local function strip_list(task)
  local text = variable(task, "spambuntu_strip")
  if not text then return nil end
  local parser = ucl.parser()
  if not parser:parse_string(text) then return nil end
  local list, out = parser:get_object(), {}
  for _, hash in ipairs(type(list) == "table" and list or {}) do
    if type(hash) == "string" and hash:match("^%x+$") and #hash == 64 then out[#out + 1] = hash:lower() end
  end
  return #out > 0 and out or nil
end

-- « deliver », « hold » (retenu : liens seulement, si le réglage le demande) ou nil.
local function fate(task)
  local action = task:get_metric_action()
  if DELIVERED[action] then return "deliver", action end
  if action ~= "quarantine" then return nil end
  for _, sym in ipairs(task:get_symbols_all() or {}) do
    if sym.name:match("^SPAMBUNTU_") and not sym.name:match("^SPAMBUNTU_URL") then
      for _, opt in ipairs(sym.options or {}) do
        if opt == HOLD_FOLDER or opt == "folder:" .. HOLD_FOLDER then return "deliver", "no action" end
      end
    end
  end
  return conf.rewrite_held and "hold" or nil, action
end

-- Renvoie (problème ou nil, pièce à retirer introuvable ?).
local function apply(task, body, headers)
  local size = tonumber(headers["x-json-length"] or "")
  if not size or size <= 0 or size > #body then return "réponse illisible" end
  local res = lib.parse(body:span(1, size))
  if not res then return "réponse illisible" end
  local remove, add = { [MARK] = 0 }, {}
  if res.changed then
    local message = body:span(size + 2)
    if #message < 10 then return "message vide" end
    if not task:set_message(message) then return "message réécrit illisible" end
    for _, h in ipairs(type(res.headers) == "table" and res.headers or {}) do
      if type(h.name) == "string" and h.name:match("^[%w-]+$") then
        remove[h.name] = 0
        if type(h.value) == "string" then add[h.name] = { value = h.value, order = 1 } end
      end
    end
    task:insert_result("SPAMBUNTU_REWRITTEN", 0.0, "liens:" .. tostring(res.links or 0), "banniere:" .. tostring(res.banner ~= "" and res.banner or "-"),
                       "pieces:" .. tostring(res.stripped or 0))
  end
  task:set_milter_reply(next(add) and { remove_headers = remove, add_headers = add } or { remove_headers = remove })
  return nil, (tonumber(res.missing) or 0) > 0
end

local id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_REWRITE",
  type = "postfilter",
  priority = 30,
  flags = "nostat,ignore_passthrough",
  callback = function(task)
    local what, action = fate(task)
    if not what then return end
    local internal = lib.is_internal(task)
    local strip, banner, prefix = strip_list(task), variable(task, "spambuntu_banner"), variable(task, "spambuntu_subject_prefix")
    local needed = strip or prefix or (internal and conf.disclaimers) or (not internal and (conf.rewrite or conf.banners))
    if what == "hold" then needed = conf.rewrite and not internal end
    if not needed then
      -- Rien à modifier : on note seulement que ces correspondants se connaissent (bannière « premier contact »).
      if conf.learn and not internal and what == "deliver" then
        rspamd_http.request({ task = task, url = lib.BASE .. "/seen", method = "POST", body = "{}", timeout = 2.0, headers = { ["X-Meta"] = lib.meta(task) }, callback = function() end })
      end
      return
    end
    rspamd_http.request({
      task = task,
      url = lib.BASE .. "/rewrite",
      method = "POST",
      body = task:get_content(),
      timeout = 30.0,
      opaque_body = true,
      headers = { ["X-Meta"] = lib.meta(task, { action = action, strip = strip, banner = banner, subject_prefix = prefix, held = what == "hold" }) },
      callback = function(err, code, body, headers)
        local problem, missing = err or (code ~= 200 and "code " .. tostring(code)) or nil, false
        if not problem then
          local good, result, absent = pcall(apply, task, body, headers)
          problem, missing = result, good and absent
          if not good then problem = "erreur : " .. tostring(result) end
        end
        if missing then
          -- L'analyse demande de retirer une pièce que la réécriture ne retrouve pas : réessayer n'y changerait rien, l'administrateur tranche.
          rspamd_logger.errx(task, "spambuntu_rewrite : pièce à retirer introuvable, message mis en quarantaine")
          task:insert_result("SPAMBUNTU_REWRITE_ERROR", 0.0, "pièce à retirer introuvable")
          task:set_pre_result({ action = "quarantine", message = "piece_introuvable", module = "spambuntu_rewrite", priority = 100 })
          return
        end
        if problem then
          rspamd_logger.errx(task, "spambuntu_rewrite : message non modifié (%s)", problem)
          task:insert_result("SPAMBUNTU_REWRITE_ERROR", 0.0, tostring(problem):sub(1, 60))
          -- Une pièce que la politique fait retirer ne doit pas passer : l'expéditeur réessaiera dans quelques minutes, rien n'est perdu.
          if strip and conf.strip_failure ~= "deliver" then
            task:set_pre_result({ action = "soft reject", message = "Try again later", module = "spambuntu_rewrite", priority = 100 })
          end
        end
      end,
    })
  end,
})
for name, text in pairs({ SPAMBUNTU_REWRITTEN = "Message modifié à la livraison", SPAMBUNTU_REWRITE_ERROR = "Modification impossible" }) do
  rspamd_config:register_symbol({ name = name, type = "virtual", parent = id, score = 0.0, description = text })
end
