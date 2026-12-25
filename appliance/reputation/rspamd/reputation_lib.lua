-- Spambuntu : fonctions pures des contrôles de connexion et de réputation (testées par tests/lua/reputation_lib_test.lua).
local M = {}

local function trim_dot(name) return (tostring(name or ""):lower():gsub("%.$", "")) end

-- Nature d'un HELO : "missing", "self", "literal", "invalid" ou nil (correct). `names` : { ["passerelle.exemple.fr"] = true }.
function M.helo_kind(helo, names)
  local h = trim_dot(helo)
  if h == "" then return "missing" end
  if names and names[h] then return "self" end
  local inner = h:match("^%[(.*)%]$") or h
  if inner:match("^%d+%.%d+%.%d+%.%d+$") or inner:match("^ipv6:") or inner:match("^[%x:%.]*:[%x:%.]*$") then return "literal" end
  if #h > 255 or not h:find(".", 1, true) or h:find("..", 1, true) or h:sub(1, 1) == "." then return "invalid" end
  for label in h:gmatch("[^%.]+") do
    if #label > 63 or not label:match("^[%w_]") or not label:match("[%w_]$") or label:match("[^%w_%-]") then return "invalid" end
  end
  return nil
end

-- Clés Redis d'une limite horaire : tranche en cours, tranche précédente, part restante de la précédente (fenêtre glissante).
function M.window(now)
  local slot = math.floor(now / 3600)
  return slot, 1 - (now - slot * 3600) / 3600
end

-- Palier d'ancienneté : `tiers` = { { days = 7, points = 4 }, ... }. Renvoie le palier le plus court qui contient l'âge, ou nil.
function M.tier(days, tiers)
  local best
  for _, t in ipairs(tiers or {}) do
    if days < t.days and (not best or t.days < best.days) then best = t end
  end
  return best
end

-- Règle d'un pays ou d'un réseau : la première dont la valeur correspond.
function M.match_rule(rules, value)
  value = tostring(value or ""):upper()
  if value == "" then return nil end
  for _, r in ipairs(rules or {}) do
    if tostring(r.value):upper() == value then return r end
  end
  return nil
end

-- Texte sûr pour une option de symbole.
function M.clean(value, limit)
  return (tostring(value or ""):gsub("[%[%]{}();,%s%c]+", "_"):sub(1, limit or 80))
end

-- L'adresse ou son domaine (ou un domaine parent) figure-t-il dans l'ensemble `set` ?
function M.listed(address, set)
  address = tostring(address or ""):lower()
  if address == "" then return false end
  if set[address] then return true end
  local domain = address:match("@([^@]+)$") or address
  while domain do
    if set[domain] then return true end
    domain = domain:match("^[^%.]+%.(.+%..+)$")
  end
  return false
end

return M
