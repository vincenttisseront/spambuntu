-- Spambuntu : contexte de l'expéditeur (premier contact, habitudes, fil détourné, nouveau RIB) et empreinte de campagne.
-- Post-filtre 7 : après l'authentification, avant le sandbox, l'IA et les règles. En observation, les signaux sont seulement
-- journalisés (SPAMBUNTU_SENDER_MONITOR). Après la décision, un message livré enrichit la base ; un message retenu n'apprend rien.
local rspamd_http = require "rspamd_http"
local ucl = require "ucl"

local ok, lib = pcall(dofile, "/etc/rspamd/spambuntu/sender_lib.lua")
if not ok or type(lib) ~= "table" then return end
local budget = dofile("/etc/rspamd/spambuntu/budget_lib.lua")

local BASE = "http://127.0.0.1:11340"
local CODES = { "FIRST_CONTACT", "NAME_NEW_ADDRESS", "REPLYTO_CHANGED", "AUTH_BREAK", "HABIT_BREAK", "FAKE_REPLY", "THREAD_HIJACK", "THREAD_LOOKALIKE", "THREAD_NAME",
                "NEW_IBAN", "IBAN_LOOKALIKE" }
local known = {}
for _, code in ipairs(CODES) do known[code] = true end

local id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_SENDER",
  type = "postfilter",
  priority = 7,
  flags = "nostat",
  callback = function(task)
    if lib.is_rescan(task) then
      task:insert_result("SPAMBUNTU_RESCAN", 0.0)       -- ce n'est pas un message reçu : la base des menaces l'ignore
      return
    end
    if task:has_pre_result() and not lib.is_internal(task) then return end
    local wait = budget.allow(task, 4.0)
    if not wait then return end
    local limit = lib.has_document(task) and lib.MAX_DOCUMENT or nil
    rspamd_http.request({
      task = task,
      url = BASE .. "/sender",
      method = "POST",
      body = lib.body(task, limit),
      timeout = wait,
      headers = { ["X-Spambuntu-Meta"] = lib.meta(task, limit) },
      callback = function(err, code, body)
        if err or code ~= 200 then return end
        local parser = ucl.parser()
        if not parser:parse_string(tostring(body)) then return end
        local res = parser:get_object()
        if type(res) ~= "table" then return end
        if res.ai == false then task:get_mempool():set_variable("spambuntu_ai_off", "1") end
        if type(res.signals) ~= "table" then return end
        for _, signal in ipairs(res.signals) do
          if type(signal) == "table" and known[signal.code] then
            -- Le premier contact est une information, sans point ni classe : il est toujours publié (bannières, règles).
            if signal.publish ~= false and (res.mode == "active" or signal.publish == true or signal.code == "FIRST_CONTACT") then
              task:insert_result("SPAMBUNTU_SENDER_" .. signal.code, 0.0, lib.option(signal.text, 120))
            else
              task:insert_result("SPAMBUNTU_SENDER_MONITOR", 0.0, signal.code)
            end
          end
        end
        -- Quarantaine demandée pour un IBAN ou un fil suspect : la règle fournie « policy_fraud » l'applique.
        if type(res.quarantine) == "string" then task:insert_result("SPAMBUNTU_POLICY_QUARANTINE_FRAUD", 0.0, lib.option(res.quarantine, 120)) end
      end,
    })
  end,
})
rspamd_config:set_metric_symbol({ name = "SPAMBUNTU_SENDER", score = 0.0, description = "Contexte de l'expéditeur" })
CODES[#CODES + 1] = "MONITOR"
for _, code in ipairs(CODES) do
  rspamd_config:register_symbol({ name = "SPAMBUNTU_SENDER_" .. code, type = "virtual", parent = id, score = 0.0, description = "Contexte de l'expéditeur : " .. code:lower() })
end

rspamd_config:register_symbol({ name = "SPAMBUNTU_POLICY_QUARANTINE_FRAUD", type = "virtual", parent = id, score = 0.0, description = "Quarantaine demandée : IBAN ou fil suspect" })
rspamd_config:register_symbol({ name = "SPAMBUNTU_RESCAN", type = "virtual", parent = id, score = 0.0, description = "Nouvelle analyse demandée par l'administrateur" })

rspamd_config:register_symbol({
  name = "SPAMBUNTU_SENDER_LEARN",
  type = "idempotent",
  flags = "nostat,ignore_passthrough",
  callback = function(task)
    if lib.is_rescan(task) then return end
    rspamd_http.request({
      task = task,
      url = BASE .. "/learn",
      method = "POST",
      body = task:get_metric_action(),
      timeout = 2.0,
      headers = { ["X-Spambuntu-Meta"] = lib.meta(task) },
      callback = function() end,
    })
  end,
})
