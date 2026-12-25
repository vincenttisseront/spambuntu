-- Spambuntu : lecture du message par le LLM, à travers le service local (post-filtre, après tous les autres moteurs).
-- Le service décide s'il faut analyser (fenêtre de score, déclencheurs, exclusions). L'IA n'ajoute que des points (et au plus -1),
-- sans pouvoir atteindre le seuil de rejet ; si le service est absent ou lent, rien ne change.
local rspamd_http = require "rspamd_http"
local ucl = require "ucl"

local ok, lib = pcall(dofile, "/etc/rspamd/spambuntu/sender_lib.lua")
if not ok or type(lib) ~= "table" then return end
local budget = dofile("/etc/rspamd/spambuntu/budget_lib.lua")

local AID_URL = "http://127.0.0.1:11340/analyze"
local TIMEOUT = 65.0        -- le service répond avant : son délai total est de 60 s au plus

local id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_AI",
  type = "postfilter",
  priority = 9,
  flags = "nostat",
  callback = function(task)
    if lib.is_internal(task) or lib.is_rescan(task) or task:has_pre_result() then return end
    if task:get_mempool():get_variable("spambuntu_ai_off") then return end     -- IA désactivée : le service l'a déjà dit
    local ms = task:get_metric_score()
    local score, reject_at = ms[1], ms[2]
    if task:get_metric_action() == "reject" then return end
    local wait = budget.allow(task, TIMEOUT)
    if not wait then return task:insert_result("SPAMBUNTU_AI_ERROR", 0.0, "délai épuisé") end
    rspamd_http.request({
      task = task,
      url = AID_URL,
      method = "POST",
      body = lib.body(task),
      timeout = wait,
      headers = { ["X-Score"] = tostring(score), ["X-Spambuntu-Meta"] = lib.meta(task) },
      callback = function(err, code, body)
        if err or code ~= 200 then
          task:insert_result("SPAMBUNTU_AI_ERROR", 0.0, "service local indisponible")
          return
        end
        local parser = ucl.parser()
        if not parser:parse_string(tostring(body)) then return end
        local res = parser:get_object()
        if type(res) ~= "table" then return end
        if res.failed then task:insert_result("SPAMBUNTU_AI_ERROR", 0.0, lib.option(res.reason, 120)) end
        if not res.used then return end
        if type(res.shadow) == "string" and res.shadow ~= "" then
          task:insert_result("SPAMBUNTU_AI_SHADOW", 0.0, lib.option(res.shadow, 80))
          return
        end
        local points = tonumber(res.points) or 0
        if points < -1 then points = -1 end
        -- L'IA ne peut pas, seule, faire rejeter définitivement un message : au plus la quarantaine.
        local ceiling = (reject_at or 15) - 0.1 - score
        if points > ceiling then points = math.max(ceiling, 0) end
        task:insert_result("SPAMBUNTU_AI", points, lib.option(res.explanation, 200))
        if type(res.symbols) == "table" then
          for _, sym in ipairs(res.symbols) do
            if type(sym) == "string" and sym:match("^SPAMBUNTU_AI_[A-Z_]+$") then task:insert_result(sym, 0.0) end
          end
        end
      end,
    })
  end,
})
rspamd_config:set_metric_symbol({ name = "SPAMBUNTU_AI", score = 1.0, description = "Analyse IA (points variables)" })

for _, sym in ipairs({ "IMPERSONATION", "CREDENTIALS", "PAYMENT", "GIFT_CARDS", "INVOICE_CHANGE", "PROMPT_INJECTION",
                       "SPAM", "PHISHING", "BEC", "MALWARE_LURE", "SCAM", "OTHER",
                       "NEWSLETTER", "PROSPECTING", "CREDENTIAL_THEFT", "ADMIN_IMPERSONATION", "CALLBACK", "CEO_FRAUD", "INVOICE_FRAUD",
                       "BANK_CHANGE", "GIFT_CARD_FRAUD", "EXTORTION", "SIMILAR", "SHADOW", "ERROR" }) do
  rspamd_config:register_symbol({ name = "SPAMBUNTU_AI_" .. sym, type = "virtual", parent = id, score = 0.0,
                                  description = "Analyse IA : " .. sym:lower() })
end
