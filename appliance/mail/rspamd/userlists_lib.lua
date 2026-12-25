-- Spambuntu : listes personnelles des destinataires (fonctions pures, testables sans Rspamd : tests/lua/userlists_lib_test.lua).
local M = {}

M.MAX_LINES = 500000

-- Texte « destinataire <tab> s|b <tab> adresse ou domaine » -> { destinataire = { s = {entrée = true}, b = {...} } }, nombre d'entrées
function M.parse(text)
  local lists, count = {}, 0
  for line in (text or ""):gmatch("[^\r\n]+") do
    if line:sub(1, 1) ~= "#" then
      local rcpt, kind, entry = line:match("^([^\t]+)\t([sb])\t([^\t]+)$")
      if rcpt then
        count = count + 1
        if count > M.MAX_LINES then break end
        local mine = lists[rcpt]
        if not mine then mine = { s = {}, b = {} }; lists[rcpt] = mine end
        mine[kind][entry] = true
      end
    end
  end
  return lists, count
end

local function domain_of(addr) return addr:match("@([^@]+)$") or "" end

-- « adresse » (correspondance exacte), « domaine » (domaine ou l'un de ses parents), ou nil ; et l'entrée trouvée.
function M.match(entries, addr)
  if addr == "" then return nil end
  if entries[addr] then return "adresse", addr end
  local domain = domain_of(addr)
  while domain:find(".", 1, true) do
    if entries[domain] then return "domaine", domain end
    domain = domain:match("^[^.]+%.(.+)$") or ""
  end
  return nil
end

local function aligned(a, b)
  if a == "" or b == "" then return false end
  if a == b then return true end
  return a:sub(-(#b + 1)) == "." .. b or b:sub(-(#a + 1)) == "." .. a
end

-- Mêmes critères que la liste sûre de l'administrateur (rules_lib.lua) : DMARC conforme, ou SPF valide et aligné.
function M.authenticated(mime_from, env_from, has_symbol)
  if has_symbol("DMARC_POLICY_ALLOW") then return true end
  return has_symbol("R_SPF_ALLOW") and aligned(domain_of(mime_from), domain_of(env_from)) and true or false
end

-- Verdict : "block", "safe" ou nil, avec l'entrée. Une adresse précise l'emporte sur un domaine ; à égalité, le blocage gagne.
-- Un expéditeur sûr mais non authentifié n'est jamais retenu : son adresse a pu être usurpée.
function M.decide(mine, mime_from, env_from, authenticated)
  if not mine then return nil end
  mime_from, env_from = (mime_from or ""):lower(), (env_from or ""):lower()
  local bkind, bentry = M.match(mine.b, mime_from)
  if not bkind then bkind, bentry = M.match(mine.b, env_from) end
  local skind, sentry
  if authenticated then skind, sentry = M.match(mine.s, mime_from) end
  if bkind and not (skind == "adresse" and bkind == "domaine") then return "block", bentry end
  if skind then return "safe", sentry end
  return nil
end

return M
