-- Spambuntu : politique d'authentification (SPF, DKIM, DMARC, ARC), fonctions pures.
-- Aucune dépendance à Rspamd : ce fichier est testé seul (tests/lua/auth_lib_test.lua), puis chargé par spambuntu_auth.lua.
local M = {}

local MAX_REASONS = 6

-- Texte sûr dans une option de symbole (journal et en-tête X-Spamd-Result).
function M.clean(value)
  return (tostring(value or ""):gsub("[^%w%.%-_=:@ ]+", "_"):sub(1, 120))
end

-- Le domaine lui-même ou un de ses sous-domaines.
function M.in_domain(domain, base)
  domain, base = tostring(domain or ""):lower(), tostring(base or ""):lower()
  if domain == "" or base == "" then return false end
  return domain == base or domain:sub(-(#base + 1)) == "." .. base
end

local function match_any(domain, list)
  for _, base in ipairs(list or {}) do
    if M.in_domain(domain, base) then return base end
  end
  return nil
end
M.match_any = match_any

-- Entrée la plus précise d'une liste {domain = ...} pour ce domaine (sous.exemple.fr avant exemple.fr).
local function best_entry(domain, entries)
  local best
  for _, e in ipairs(entries or {}) do
    if M.in_domain(domain, e.domain) and (not best or #e.domain > #best.domain) then best = e end
  end
  return best
end
M.best_entry = best_entry

-- Même domaine organisationnel (alignement souple de DMARC). `tld` : fonction domaine -> domaine organisationnel.
local function aligned(a, b, tld)
  if not a or not b or a == "" or b == "" then return false end
  a, b = a:lower(), b:lower()
  return a == b or tld(a) == tld(b)
end
M.aligned = aligned

-- ------------------------------------------------------------------ authentification alignée

-- input.names : {SYMBOLE = true} ; input.dkim : { {domain, result = "+", "-", "?" ou "~"} } ; input.env_domain : domaine
-- de l'enveloppe (ou du HELO si l'expéditeur est vide). Retourne "pass", "unknown" (erreur DNS temporaire) ou "fail".
function M.authenticated(input, from_domain, need, tld)
  local unknown = false
  for _, sig in ipairs(input.dkim or {}) do
    if aligned(sig.domain, from_domain, tld) then
      if sig.result == "+" then return "pass" end
      if sig.result == "?" then unknown = true end
    end
  end
  if need ~= "dkim" and aligned(input.env_domain, from_domain, tld) then
    if input.names.R_SPF_ALLOW then return "pass" end
    if input.names.R_SPF_DNSFAIL then unknown = true end
  end
  return unknown and "unknown" or "fail"
end

-- ------------------------------------------------------------------ ARC

-- Chaîne ARC digne de confiance pour ce message ? Il faut une chaîne valide ET que tous les scellements, du dernier en
-- remontant, viennent de transitaires de confiance : un maillon inconnu ajouté après un maillon connu a pu réécrire le
-- message. On lit alors le résultat DMARC constaté par le PREMIER maillon de confiance de cette suite, et le domaine
-- qu'il a vérifié doit être celui de l'expéditeur affiché. Retourne le domaine du transitaire, ou nil.
function M.arc_trusted(arc, from_domain, trusted, tld)
  if type(arc) ~= "table" or not arc.valid or #(trusted or {}) == 0 then return nil end
  local by_index, count = {}, 0
  for _, seal in ipairs(arc.seals or {}) do
    local i = tonumber(seal.i)
    if not i or by_index[i] then return nil end
    by_index[i] = tostring(seal.d or ""):lower()
    count = count + 1
  end
  if count == 0 or not by_index[count] then return nil end
  local first
  for i = count, 1, -1 do
    if not by_index[i] or not match_any(by_index[i], trusted) then break end
    first = i
  end
  if not first then return nil end
  local found
  for _, ar in ipairs(arc.results or {}) do
    if tonumber(ar.i) == first then
      if found then return nil end                       -- deux en-têtes pour le même maillon : chaîne ambiguë
      found = ar
    end
  end
  if not found or tostring(found.dmarc or ""):lower() ~= "pass" then return nil end
  if not found.from or not aligned(tostring(found.from), from_domain, tld) then return nil end
  return by_index[first]
end

-- ------------------------------------------------------------------ décision

local FAILURES = {   -- ce qu'une exception (ou un transitaire de confiance) neutralise
  spf = { "R_SPF_FAIL", "R_SPF_SOFTFAIL", "R_SPF_NEUTRAL", "R_SPF_NA", "R_SPF_PERMFAIL", "R_SPF_DNSFAIL" },
  dkim = { "R_DKIM_REJECT", "R_DKIM_NA", "R_DKIM_PERMFAIL", "R_DKIM_TEMPFAIL" },
  dmarc = { "DMARC_POLICY_REJECT", "DMARC_POLICY_QUARANTINE", "DMARC_POLICY_SOFTFAIL", "DMARC_NA", "DMARC_BAD_POLICY", "DMARC_DNSFAIL" },
}
local FORWARDING = { "R_SPF_FAIL", "R_SPF_SOFTFAIL", "R_DKIM_REJECT", "DMARC_POLICY_REJECT", "DMARC_POLICY_QUARANTINE", "DMARC_POLICY_SOFTFAIL" }
local POLICY_SYMBOL = {
  reject = "SPAMBUNTU_POLICY_REJECT_AUTH", quarantine = "SPAMBUNTU_POLICY_QUARANTINE_AUTH", tag = "SPAMBUNTU_POLICY_TAG_AUTH",
}

-- Décide pour un message. Retourne { remove = {symboles}, insert = { {symbole, points, option} }, defer = {motifs} }.
-- input : names, from_domains (domaines des adresses From affichées), env_domain, dkim, arc,
--         in_networks(liste) -> booléen (l'adresse IP d'envoi appartient-elle à cette liste ?), tld
function M.decide(input, conf)
  local out = { remove = {}, insert = {}, defer = {} }
  local names, tld = {}, input.tld
  for name in pairs(input.names) do names[name] = true end
  local from_domain = input.from_domains[1] or ""
  local reasons = { reject = {}, quarantine = {}, tag = {} }

  local function drop(list)
    local hit
    for _, name in ipairs(list) do
      if names[name] then
        names[name] = nil
        out.remove[#out.remove + 1] = name
        hit = hit or name
      end
    end
    return hit
  end
  local function act(action, why)
    if action == "defer" then out.defer[#out.defer + 1] = M.clean(why)
    elseif reasons[action] then reasons[action][#reasons[action] + 1] = M.clean(why) end
  end

  -- 1. Transitaire de confiance : l'échec vient de la redirection, pas de l'expéditeur.
  local forwarder = M.arc_trusted(input.arc, from_domain, conf.arc_trusted, tld)
  if forwarder then
    local hit = drop(FORWARDING)
    out.insert[#out.insert + 1] = { "SPAMBUNTU_ARC_TRUSTED", 0.0, M.clean(forwarder .. (hit and " annule " .. hit or "")) }
  end

  -- 2. Exceptions : SPF se vérifie sur le domaine de l'enveloppe, le reste sur l'adresse affichée.
  local function exception(domain, what)
    for _, e in ipairs(conf.exceptions or {}) do
      if e.ignore[what] and M.in_domain(domain, e.domain) and (#(e.networks or {}) == 0 or input.in_networks(e.networks)) then return e end
    end
    return nil
  end
  for _, what in ipairs({ "spf", "dkim", "dmarc" }) do
    local e = exception(what == "spf" and input.env_domain or from_domain, what)
    local hit = e and drop(FAILURES[what])
    if hit then out.insert[#out.insert + 1] = { "SPAMBUNTU_AUTH_EXEMPT", 0.0, M.clean(what:upper() .. " ignore " .. e.domain .. " " .. hit) } end
  end

  -- 3. Usurpation d'un domaine protégé, puis domaines qui doivent toujours être authentifiés.
  for _, domain in ipairs(input.from_domains) do
    local spoof = conf.own_spoof or {}
    local own, required = match_any(domain, conf.domains), best_entry(domain, conf.requirements)
    if own or required then
      if exception(domain, "spoof") then
        out.insert[#out.insert + 1] = { "SPAMBUNTU_AUTH_EXEMPT", 0.0, M.clean("authentification non exigee " .. domain) }
      elseif not (forwarder and domain == from_domain) then
        if own then
          local state = M.authenticated(input, domain, "any", tld)
          if state == "fail" then
            out.insert[#out.insert + 1] = { "SPAMBUNTU_AUTH_OWN_SPOOF", spoof.action == "score" and (tonumber(spoof.points) or 0) or 0.0, M.clean(domain) }
            act(spoof.action, "domaine usurpe " .. domain)
          elseif state == "unknown" then
            out.insert[#out.insert + 1] = { "SPAMBUNTU_AUTH_OWN_SPOOF", 0.0, M.clean(domain .. " indetermine erreur DNS") }
          end
        end
        if required and M.authenticated(input, domain, required.need, tld) == "fail" then
          out.insert[#out.insert + 1] = { "SPAMBUNTU_AUTH_REQUIRED", 0.0, M.clean(required.domain) }
          act(required.action, "authentification exigee " .. required.domain)
        end
      end
    end
  end

  -- 4. Politique par résultat. DMARC conforme : un échec SPF ou DKIM isolé (redirection, liste) ne retient pas le message.
  local covered = conf.dmarc_pass_wins and names.DMARC_POLICY_ALLOW
  for _, p in ipairs(conf.policies or {}) do
    local hit = names[p.symbol]
    if p.symbol == "AUTH_NA" then hit = names.R_SPF_NA and names.R_DKIM_NA and names.DMARC_NA and names.ARC_NA end
    if p.symbol == "R_DKIM_REJECT" and names.R_DKIM_ALLOW then hit = false end      -- une autre signature est valide
    if hit and not (covered and p.symbol:sub(1, 5) ~= "DMARC") then
      local domain = p.symbol:sub(1, 5) == "R_SPF" and input.env_domain or from_domain
      act(p.action, p.label .. " " .. tostring(domain or ""))
    end
  end

  for _, action in ipairs({ "reject", "quarantine", "tag" }) do
    for i, why in ipairs(reasons[action]) do
      if i > MAX_REASONS then break end
      out.insert[#out.insert + 1] = { POLICY_SYMBOL[action], 0.0, why }
    end
  end
  return out
end

return M
