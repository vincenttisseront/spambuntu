-- Spambuntu : adresses de signalement (abuse@, phishing@…). Un signalement contient, par nature, un message dangereux : il ne
-- doit être ni rejeté ni mis en quarantaine. Le pré-filtre l'accepte sans l'analyser, mais seulement s'il vient d'un serveur
-- interne, et seulement si TOUS ses destinataires sont des adresses de signalement : le message part alors vers le dépôt des
-- signalements, jamais vers une boîte. Un signalement envoyé de l'extérieur, même authentifié, suit le filtrage normal.
-- Provenance transmise au programme de dépôt par un en-tête que l'expéditeur ne peut pas forger (il est toujours réécrit).
local ucl = require "ucl"
local rspamd_logger = require "rspamd_logger"

local HEADER = "X-Spambuntu-Report"
local sender = dofile("/etc/rspamd/spambuntu/sender_auth.lua")
local parser = ucl.parser()
if not parser:parse_file("/etc/rspamd/local.d/spambuntu-reports.json") then return end       -- aucune adresse de signalement
local conf = parser:get_object()
if type(conf) ~= "table" or type(conf.addresses) ~= "table" then return end
local wanted, domains = {}, {}
for _, a in ipairs(conf.addresses) do wanted[tostring(a):lower()] = true end
for _, d in ipairs(conf.domains or {}) do domains[tostring(d):lower()] = true end

local function any_report(task)
  for _, r in ipairs(task:get_recipients("smtp") or {}) do
    if wanted[(r.addr or ""):lower()] then return true end
  end
  return false
end

local function to_reports(task)
  local rcpts = task:get_recipients("smtp") or {}
  if #rcpts == 0 then return false end
  for _, r in ipairs(rcpts) do
    if not wanted[(r.addr or ""):lower()] then return false end
  end
  return true
end

local function origin(task)
  if task:get_user() then return "internal" end
  local ip = task:get_from_ip()
  if ip and ip:is_valid() and ip:is_local() then return "internal" end
  local from = (task:get_from("mime") or {})[1]
  local own = from and from.domain and domains[from.domain:lower()]
  if own and sender.authenticated(task) then return "authenticated" end
  return "external"
end

rspamd_config:register_symbol({
  name = "SPAMBUNTU_REPORT_INTAKE",
  type = "prefilter",
  priority = 10,
  flags = "nostat",
  callback = function(task)
    if to_reports(task) and origin(task) == "internal" then
      task:set_milter_reply({ remove_headers = { [HEADER] = 0 }, add_headers = { [HEADER] = "internal" } })
      task:set_pre_result({ action = "no action", message = "signalement", module = "spambuntu_reports" })
    end
  end,
})

-- Tous les autres messages : filtrage complet, puis provenance réelle dans l'en-tête, même si une adresse de signalement n'est qu'un des
-- destinataires. « ignore_passthrough » : sans lui, ce filtre serait sauté dès que les règles ont décidé, et l'en-tête écrit par
-- l'expéditeur ferait foi.
rspamd_config:register_symbol({
  name = "SPAMBUNTU_REPORT_ORIGIN",
  type = "postfilter",
  priority = 21,
  flags = "nostat,ignore_passthrough",
  callback = function(task)
    local from = origin(task)
    if to_reports(task) and from == "internal" then return end                                        -- déjà fait à l'arrivée
    task:set_milter_reply({ remove_headers = { [HEADER] = 0 }, add_headers = any_report(task) and { [HEADER] = from } or nil })
  end,
})
rspamd_logger.infox(rspamd_config, "spambuntu_reports : %s adresse(s) de signalement", #conf.addresses)
