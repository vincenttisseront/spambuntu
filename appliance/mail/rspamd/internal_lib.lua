-- Spambuntu : reconnaît le courrier entre boîtes d'un nœud Boîtes appairé, que le nœud fait passer par la passerelle.
--
-- Ce n'est ni un message d'Internet (aucun contrôle d'expéditeur, de réputation ou de spam ne lui convient) ni un simple envoi vers
-- l'extérieur (personne d'autre ne l'analysera) : ses pièces jointes et ses liens sont analysés, puis des règles à lui décident.
-- L'adresse du nœud et ses domaines viennent de ce que l'administrateur a accordé (section « nodes ») : un message d'Internet ne peut pas
-- se faire passer pour interne.
local ucl = require "ucl"

local M = { CONF = "/etc/rspamd/local.d/spambuntu-internal.json" }

local function domain_of(address) return tostring(address or ""):lower():match("@([^@]+)$") or "" end

-- Lit { nodes = { { address, domains } } }. Fichier absent : aucun nœud.
function M.load(path)
  local parser = ucl.parser()
  local out = { by_address = {}, all = {} }
  if not parser:parse_file(path or M.CONF) then return out end
  local conf = parser:get_object()
  for _, node in ipairs(type(conf) == "table" and type(conf.nodes) == "table" and conf.nodes or {}) do
    local own = {}
    for _, domain in ipairs(type(node.domains) == "table" and node.domains or {}) do own[domain], out.all[domain] = true, true end
    if type(node.address) == "string" then out.by_address[node.address] = own end
  end
  return out
end

-- « all » : tous les destinataires ont leur boîte sur un nœud ; « some » : quelques-uns seulement, le reste part à l'extérieur ; nil : rien d'interne.
function M.kind(task, nodes)
  if not next(nodes.by_address) or task:get_user() then return nil end
  local ip = task:get_from_ip()
  local own = ip and ip:is_valid() and nodes.by_address[tostring(ip)]
  local from = task:get_from("smtp")
  local sender = from and from[1] and from[1].addr or ""
  -- Expéditeur vide : Postfix l'accepte d'un utilisateur authentifié. Sans cela, il suffirait de l'effacer pour n'être analysé par personne.
  if not own or (sender ~= "" and not own[domain_of(sender)]) then return nil end
  local inside, outside = false, false
  for _, rcpt in ipairs(task:get_recipients("smtp") or {}) do
    if nodes.all[domain_of(rcpt.addr)] then inside = true else outside = true end
  end
  return inside and (outside and "some" or "all") or nil
end

-- Le message a-t-il un destinataire sur un nœud ?
function M.to_node(task, nodes)
  for _, rcpt in ipairs(task:get_recipients("smtp") or {}) do
    if nodes.all[domain_of(rcpt.addr)] then return true end
  end
  return false
end

return M
