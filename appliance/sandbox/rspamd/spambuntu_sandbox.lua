-- Spambuntu : sandbox des pièces jointes.
--   priorité 8  : le service local analyse les pièces (lecture statique, verdict de détonation déjà connu) ; son verdict
--                 devient un symbole que les règles exploitent (mode « enforce ») ou une simple trace (mode « monitor ») ;
--   priorité 25 : après les règles, si une pièce est passée au second niveau, le service apprend ce qui est décidé pour le
--                 message ; si un verdict manque encore, que la rétention est activée et qu'il allait être livré, il est mis en
--                 attente et le service le libérera ou le gardera.
-- Si le service est absent ou lent, rien ne change : le message suit son cours.
local rspamd_http = require "rspamd_http"
local rspamd_logger = require "rspamd_logger"
local ucl = require "ucl"

local budget = dofile("/etc/rspamd/spambuntu/budget_lib.lua")
local internal_lib = dofile("/etc/rspamd/spambuntu/internal_lib.lua")
local nodes = internal_lib.load()
local BASE = "http://127.0.0.1:11341"
local PENDING, HELD = "spambuntu_sandbox_pending", "spambuntu_sandbox_hold"

local function decode(err, code, body)
  if err or code ~= 200 then return nil end
  local parser = ucl.parser()
  if not parser:parse_string(tostring(body)) then return nil end
  local res = parser:get_object()
  if type(res) ~= "table" or not res.ok then return nil end
  return res
end

local function header_safe(text) return (tostring(text or ""):gsub("[%c]", " "):sub(1, 4000)) end

local function addresses(list)
  local out = {}
  for _, a in ipairs(list or {}) do
    if a.addr and a.addr ~= "" and #out < 50 then out[#out + 1] = (a.addr:gsub("[,%s]", "")) end
  end
  return table.concat(out, ",")
end

-- Empreintes notées par le module des pièces jointes (listes JSON de SHA-256).
local function digests(task, ...)
  local out = {}
  for _, name in ipairs({ ... }) do
    for digest in tostring(task:get_mempool():get_variable(name) or ""):gmatch("%x+") do
      if #digest == 64 and #out < 100 then out[#out + 1] = digest end
    end
  end
  return table.concat(out, ",")
end

-- Même définition que les règles et les pièces jointes : « out » pour vos serveurs (réseaux de confiance, adresses privées) et les
-- utilisateurs authentifiés, sauf le courrier entre boîtes d'un nœud appairé, analysé comme l'entrant ; nil pour les messages de la passerelle elle-même (résumés, alertes), jamais analysés ; « in » sinon.
local function direction(task)
  if task:get_user() then return "out" end
  local ip = task:get_from_ip()
  if not ip or not ip:is_valid() then return "in" end
  local text = tostring(ip)
  if text:match("^127%.") or text == "::1" then return nil end
  return ip:is_local() and not internal_lib.kind(task, nodes) and "out" or "in"
end

-- Une pièce autre que du texte affiché ? (le tri fin est fait par le service)
local function has_attachment(task)
  for _, part in ipairs(task:get_parts() or {}) do
    if not part:is_multipart() then
      local name = part:get_filename()
      if (name and name ~= "") or not (part:is_text() or part:is_image()) then return true end
    end
  end
  return false
end

local id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_SANDBOX",
  type = "postfilter",
  priority = 8,
  flags = "nostat",
  callback = function(task)
    local way = direction(task)
    if not way or not has_attachment(task) then return end
    local wait = budget.allow(task, 20.0)
    if not wait then return rspamd_logger.warnx(task, "spambuntu_sandbox : délai du message épuisé, pièces non analysées") end
    rspamd_http.request({
      task = task,
      url = BASE .. "/analyze",
      method = "POST",
      body = task:get_content(),
      timeout = wait,
      headers = {
        ["X-Queue-Id"] = tostring(task:get_queue_id() or ""),
        ["X-From"] = header_safe(addresses(task:get_from("smtp"))),
        ["X-Rcpt"] = header_safe(addresses(task:get_recipients("smtp"))),
        ["X-Mid"] = header_safe(task:get_message_id()),
        ["X-Direction"] = way,                                                        -- le réglage « courrier sortant » est relu par le service
        ["X-Skip"] = digests(task, "spambuntu_strip", "spambuntu_files_allowed"),     -- jamais livrée, ou empreinte autorisée
        ["X-Accepted"] = digests(task, "spambuntu_files_accepted"),                   -- type accepté : seul le comportement compte
      },
      callback = function(err, code, body)
        local res = decode(err, code, body)
        if not res then
          if err then rspamd_logger.infox(task, "spambuntu_sandbox : service indisponible (%s)", err) end
          return
        end
        local explanation = type(res.explanation) == "string" and res.explanation:gsub("[%[%];,\r\n]", " "):sub(1, 200) or ""
        if res.linked == true then task:get_mempool():set_variable(PENDING, res.pending == true and "1" or "0") end
        if res.mode == "monitor" then
          if res.verdict ~= "none" then task:insert_result("SPAMBUNTU_SANDBOX_MONITOR", 0.0, tostring(res.verdict) .. ": " .. explanation) end
          return
        end
        if res.mode ~= "enforce" or type(res.symbols) ~= "table" then return end
        for _, sym in ipairs(res.symbols) do
          if type(sym) == "string" and sym:match("^SPAMBUNTU_SANDBOX_[A-Z_]+$") then
            task:insert_result(sym, 0.0, explanation)
          end
        end
      end,
    })
  end,
})
rspamd_config:set_metric_symbol({ name = "SPAMBUNTU_SANDBOX", score = 0.0, description = "Sandbox des pièces jointes" })

-- Rétention. « ignore_passthrough » : sans lui, Rspamd saute ce filtre dès que les règles ont fixé l'action.
local function rule_options(task)
  local sym = task:get_symbol("SPAMBUNTU_RULE")
  return type(sym) == "table" and sym[1] and sym[1].options or nil
end

local hold_id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_SANDBOX_RETENTION",
  type = "postfilter",
  priority = 25,
  flags = "nostat,ignore_passthrough",
  callback = function(task)
    local pending = task:get_mempool():get_variable(PENDING)
    if not pending then return end
    local action = tostring(task:get_metric_action())
    rspamd_http.request({
      task = task,
      url = BASE .. "/hold",
      method = "POST",
      body = "",
      timeout = 5.0,
      headers = { ["X-Queue-Id"] = tostring(task:get_queue_id() or ""), ["X-Action"] = action, ["X-Pending"] = tostring(pending) },
      callback = function(err, code, body)
        local res = decode(err, code, body)
        if not res or res.hold ~= true then return end                         -- personne pour libérer le message : on ne le retient pas
        local opts = rule_options(task)
        if opts and #opts >= 1 then                                           -- même règle, mais dossier « analyse » réservé à l'administrateur
          local new = { opts[1], "folder:analyse", "access:admin" }
          for i = 2, #opts do
            if opts[i]:find(":", 1, true) and not opts[i]:match("^folder:") and not opts[i]:match("^access:") then new[#new + 1] = opts[i] end
          end
          task:remove_result("SPAMBUNTU_RULE")
          task:insert_result("SPAMBUNTU_RULE", 0.0, unpack(new))
        end
        task:insert_result("SPAMBUNTU_SANDBOX_HOLD", 0.0, action == "add header" and "marquer" or "livrer")
        task:get_mempool():set_variable(HELD, action)
      end,
    })
  end,
})

-- La mise en attente elle-même vient tout à la fin, après l'écriture des en-têtes : le message garde ceux d'un message livré
-- (il n'est pas marqué X-Spam s'il est finalement libéré) et les filtres suivants le préparent comme tel.
rspamd_config:register_symbol({
  name = "SPAMBUNTU_SANDBOX_ATTENTE",
  type = "idempotent",
  priority = 10,
  flags = "nostat,explicit_disable,ignore_passthrough",
  callback = function(task)
    if task:get_mempool():get_variable(HELD) then
      task:set_pre_result({ action = "quarantine", message = "analyse en cours", module = "spambuntu_sandbox", priority = 50 })
    end
  end,
})

for _, sym in ipairs({ "MALICIOUS", "SUSPICIOUS", "PHISHING", "CLEAN", "ERROR", "MONITOR", "URL_MALICIOUS", "URL_SUSPICIOUS" }) do
  rspamd_config:register_symbol({ name = "SPAMBUNTU_SANDBOX_" .. sym, type = "virtual", parent = id, score = 0.0,
                                  description = "Sandbox : " .. sym:lower() })
end
rspamd_config:register_symbol({ name = "SPAMBUNTU_SANDBOX_HOLD", type = "virtual", parent = hold_id, score = 0.0, description = "Sandbox : message retenu jusqu'au verdict" })
