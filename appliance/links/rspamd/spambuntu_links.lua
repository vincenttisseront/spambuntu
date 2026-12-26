-- Spambuntu : analyse des liens par le service local (post-filtre, avant le sandbox, l'IA et les règles).
-- Le module ne décide rien : il ajoute des symboles. Service absent, lent ou en erreur : au plus SPAMBUNTU_URL_ERROR, le message suit son cours.
local rspamd_http = require "rspamd_http"
local rspamd_logger = require "rspamd_logger"

local ok, lib = pcall(dofile, "/etc/rspamd/spambuntu/links_lib.lua")
if not ok then
  rspamd_logger.errx(rspamd_config, "spambuntu_links : bibliothèque illisible, analyse désactivée")
  return
end
local budget = dofile("/etc/rspamd/spambuntu/budget_lib.lua")
local conf = lib.load() or {}
local internal_lib = dofile("/etc/rspamd/spambuntu/internal_lib.lua")
local nodes = internal_lib.load()
local ALLOWED = { SPAMBUNTU_POLICY_REJECT_URL = true, SPAMBUNTU_POLICY_QUARANTINE_URL = true, SPAMBUNTU_POLICY_TAG_URL = true }
local NAMES = { "BLOCKED", "FEED", "HOMOGLYPH", "LOOKALIKE", "OBFUSCATED", "MISMATCH", "SHORTENER", "REDIRECTOR", "FREEHOST", "DOWNLOAD", "TARGETED", "ACTIVE",
                "QRCODE", "NEW_DOMAIN", "PAGE", "SUSPICIOUS", "MALICIOUS", "MALWARE", "MONITOR", "ERROR" }

local id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_URL",
  type = "postfilter",
  priority = 7,
  flags = "nostat",
  callback = function(task)
    if not conf.mode or conf.mode == "off" or (lib.is_internal(task) and not internal_lib.kind(task, nodes)) or task:get_metric_action() == "reject" then return end
    if task:get_size() > (conf.max_mb or 40) * 1024 * 1024 then return end
    local wait = budget.allow(task, conf.timeout or 20.0)
    if not wait then return task:insert_result("SPAMBUNTU_URL_ERROR", 0.0, "délai épuisé") end
    rspamd_http.request({
      task = task,
      url = lib.BASE .. "/analyze",
      method = "POST",
      body = task:get_content(),
      timeout = wait,
      headers = { ["X-Meta"] = lib.meta(task) },
      callback = function(err, code, body)
        local res = not err and code == 200 and lib.parse(body)
        if not res then
          task:insert_result("SPAMBUNTU_URL_ERROR", 0.0, tostring(err or code):sub(1, 60))
          return
        end
        for _, sym in ipairs(type(res.symbols) == "table" and res.symbols or {}) do
          local name = tostring(sym.name)
          if ALLOWED[name] or name:match("^SPAMBUNTU_URL_[A-Z_]+$") then
            local option = tostring(sym.option or ""):gsub("[%[%];,{}\r\n]", " "):sub(1, 200)
            if option ~= "" then task:insert_result(name, 0.0, option) else task:insert_result(name, 0.0) end
          end
        end
      end,
    })
  end,
})
rspamd_config:set_metric_symbol({ name = "SPAMBUNTU_URL", score = 0.0, description = "Analyse des liens" })
for _, name in ipairs(NAMES) do
  rspamd_config:register_symbol({ name = "SPAMBUNTU_URL_" .. name, type = "virtual", parent = id, score = 0.0, description = "Liens : " .. name:lower() })
end
for name in pairs(ALLOWED) do
  rspamd_config:register_symbol({ name = name, type = "virtual", parent = id, score = 0.0, description = "Politique des liens" })
end
