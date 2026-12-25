-- Spambuntu : l'adresse affichée (From) est-elle prouvée ? Une signature DKIM ou un SPF valides ne prouvent rien à eux seuls : l'expéditeur
-- d'un faux message signe avec SON domaine. Il faut DMARC conforme, ou un contrôle valide pour le même domaine que l'adresse affichée.
local rspamd_util = require "rspamd_util"

local M = {}

local function same(a, b)
  if a == "" or b == "" then return false end
  a, b = a:lower(), b:lower()
  return a == b or rspamd_util.get_tld(a) == rspamd_util.get_tld(b)
end

function M.authenticated(task)
  local from = task:get_from("mime") or {}
  if #from ~= 1 then return false end                       -- plusieurs adresses affichées : aucune n'est prouvée
  if task:has_symbol("DMARC_POLICY_ALLOW") then return true end
  local shown = (from[1].addr or ""):match("@([^@]+)$") or ""
  local env = ((task:get_from("smtp") or {})[1] or {}).addr or ""
  if task:has_symbol("R_SPF_ALLOW") and same(shown, env:match("@([^@]+)$") or "") then return true end
  local trace = task:get_symbol("DKIM_TRACE")               -- options « domaine:+ » (signature valide), « domaine:- »…
  for _, option in ipairs(trace and trace[1] and trace[1].options or {}) do
    local domain = tostring(option):match("^(.+):%+$")
    if domain and same(shown, domain) then return true end
  end
  return false
end

return M
