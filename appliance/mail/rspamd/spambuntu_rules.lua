-- Spambuntu : règles de filtrage ordonnées (post-filtre). Chargé par Rspamd (rspamd.local.lua) ; la configuration
-- (règles entrantes et sortantes, listes, signaux) est écrite par spambuntu-mail dans spambuntu-rules.json, les groupes
-- d'adresses par la section « groups » et par spambuntu-groups dans spambuntu-groups.json (relu à chaud).
--
-- Le post-filtre s'exécute APRÈS tous les moteurs (priorité 20) : il voit donc toutes les règles déclenchées. Il fixe
-- l'action finale et ajoute les en-têtes de la règle retenue. Sans configuration lisible, il ne fait rien : les seuils de
-- score de Rspamd restent alors seuls juges (repli sûr).
--
-- Courrier entrant : tout ce qui vient d'ailleurs. Courrier sortant : réseau de confiance ou utilisateur authentifié ; sans
-- règle sortante qui s'applique, ce module n'intervient pas. Courrier entre boîtes d'un nœud appairé (internal_lib.lua) : règles internes,
-- fixes, puis règles sortantes s'il a aussi des destinataires à l'extérieur. Messages de la passerelle elle-même (résumé de quarantaine,
-- alertes, avis de non-remise, déposés localement) : jamais évalués.
local ucl = require "ucl"
local rspamd_logger = require "rspamd_logger"
local rspamd_regexp = require "rspamd_regexp"
local rspamd_util = require "rspamd_util"
local hash = require "rspamd_cryptobox_hash"

local LIB_PATH = "/etc/rspamd/spambuntu/rules_lib.lua"
local CONF_PATH = "/etc/rspamd/local.d/spambuntu-rules.json"
local GROUPS_PATH = "/etc/rspamd/local.d/spambuntu-groups.json"
local LOOP_KEY_PATH = "/etc/rspamd/spambuntu/loop.key"
local REJECT_MESSAGE = "Message refused by security policy"
local DEFER_MESSAGE = "Message temporarily deferred by security policy, try again later"
local LOOP_HEADER = "X-Spambuntu-Loop"
local TEST_HEADER = "X-Spambuntu-Test"      -- en-tête de la REQUÊTE HTTP locale (page « Tester les règles »), jamais du message
local MAX_PARTS, MAX_INNER_FILES, MAX_URLS = 200, 1000, 2000

local ok, lib = pcall(dofile, LIB_PATH)
if not ok or type(lib) ~= "table" then
  rspamd_logger.errx(rspamd_config, "spambuntu_rules : bibliothèque illisible (%s), règles désactivées", LIB_PATH)
  return
end

local function read_json(path)
  local parser = ucl.parser()
  if not parser:parse_file(path) then return nil end
  local obj = parser:get_object()
  return type(obj) == "table" and obj or nil
end

local internal_lib = dofile("/etc/rspamd/spambuntu/internal_lib.lua")
local nodes = internal_lib.load()

local conf = read_json(CONF_PATH)
if not conf then
  rspamd_logger.errx(rspamd_config, "spambuntu_rules : configuration illisible (%s), règles désactivées", CONF_PATH)
  return
end
if conf.enabled == false or type(conf.rules) ~= "table" or type(conf.thresholds) ~= "table" then return end

local lists = {
  block = lib.compile_list((conf.lists or {}).block, (conf.lists_until or {}).block),
  safe = lib.compile_list((conf.lists or {}).safe, (conf.lists_until or {}).safe),
  named = {}, groups = {},
}
for id, def in pairs(conf.named or {}) do lists.named[id] = lib.compile_named(def) end

local function load_groups(text)
  local parser = ucl.parser()
  if not parser:parse_string(text) then return nil end
  local obj, out, count = parser:get_object(), {}, 0
  for id, members in pairs(type(obj) == "table" and obj.groups or {}) do out[id] = lib.compile_list(members); count = count + 1 end
  return out, count
end
-- Table de correspondance surveillée par Rspamd : un groupe modifié (annuaire synchronisé) est pris en compte sans rechargement.
rspamd_config:add_map({
  url = "file://" .. GROUPS_PATH, type = "callback", description = "Spambuntu : groupes d'adresses utilisés par les règles",
  callback = function(data)
    local groups, count = load_groups(tostring(data))
    if not groups then
      rspamd_logger.errx(rspamd_config, "spambuntu_rules : groupes illisibles (%s), version précédente conservée", GROUPS_PATH)
      return
    end
    lists.groups = groups
    rspamd_logger.infox(rspamd_config, "spambuntu_rules : %s groupes chargés", count)
  end,
})

-- Expressions régulières : PCRE sans casse et en UTF-8, compilées une fois. Rspamd borne le nombre d'essais de chaque recherche.
local compiled = {}
lib.regex = function(pattern)
  if compiled[pattern] == nil then
    local good, re = pcall(rspamd_regexp.create, "/" .. pattern:gsub("/", "\\/") .. "/iu")
    if not good or not re then
      rspamd_logger.errx(rspamd_config, "spambuntu_rules : expression refusée (%s)", pattern)
      compiled[pattern] = false
    else
      compiled[pattern] = {
        match = function(text) return re:match(text) and true or false end,
        all = function(text)
          local found = re:search(text)
          return type(found) == "table" and found or {}
        end,
      }
    end
  end
  return compiled[pattern] or nil
end

-- Un message d'essai n'apprend rien : l'apprentissage automatique (filtre bayésien, réseau neuronal) demande d'abord ce verdict.
local lua_verdict = require "lua_verdict"
local verdict_of = lua_verdict.get_specific_verdict
lua_verdict.get_specific_verdict = function(what, task)
  if task:get_request_header(TEST_HEADER) then return "passthrough" end
  return verdict_of(what, task)
end

local loop_key
do
  local fh = io.open(LOOP_KEY_PATH, "r")
  loop_key = fh and fh:read("*l") or nil
  if fh then fh:close() end
  if not loop_key or #loop_key < 16 then loop_key = "spambuntu:" .. (rspamd_util.get_hostname() or "") end
end

-- ------------------------------------------------------------------------- lecture du message

local function addresses(list)
  local out = {}
  for _, a in ipairs(list or {}) do
    if a.addr and a.addr ~= "" then out[#out + 1] = a.addr end
  end
  return out
end

-- « in » : à évaluer avec les règles entrantes ; « out » : sortantes ; nil : message de la passerelle elle-même.
local function direction(task)
  if task:get_user() then return "out" end
  local ip = task:get_from_ip()
  if not ip or not ip:is_valid() then return nil end
  local text = tostring(ip)
  if text:match("^127%.") or text == "::1" then return nil end
  return ip:is_local() and "out" or "in"
end

-- Marque propre à ce message et à cette passerelle : impossible à fabriquer sans la clé, reconnue si le message revient.
local function loop_token(task)
  local h = hash.create_specific("sha256")
  h:update(loop_key .. "\n" .. (task:get_message_id() or "") .. "\n" .. (task:get_header("Date") or ""))
  return h:hex():sub(1, 40)
end

local function read_text(task)
  local parts, left = {}, lib.MAX_TEXT
  for i, part in ipairs(task:get_text_parts() or {}) do
    if i > 50 or left <= 0 then break end
    local content = part:get_content()
    if content then
      content = tostring(content):sub(1, left)
      parts[#parts + 1], left = content, left - #content
    end
  end
  return table.concat(parts, "\n")
end

local function read_attachments(task)
  local out, inner = {}, 0
  for i, part in ipairs(task:get_parts() or {}) do
    if i > MAX_PARTS then break end
    if part:is_attachment() then
      local kind, sub = part:get_type()
      out[#out + 1] = { name = part:get_filename() or "", type = (kind and sub) and (kind .. "/" .. sub) or "", size = part:get_length() or 0,
                        ext = part:get_detected_ext() or "", part = part }
      local archive = part:is_archive() and part:get_archive()
      for _, name in ipairs(archive and archive:get_files(MAX_INNER_FILES) or {}) do
        inner = inner + 1
        if inner > MAX_INNER_FILES then break end
        out[#out + 1] = { name = tostring(name), inner = true }
      end
    end
  end
  return out
end

local READERS = {
  names = function(task)
    local names = {}
    for _, sym in ipairs(task:get_symbols_all() or {}) do
      if not sym.name:match("^SPAMBUNTU_RULE") then names[sym.name] = true end
    end
    return names
  end,
  raw = function(task) return task:get_metric_score()[1] end,
  mime_from = function(task) return addresses(task:get_from("mime"))[1] or "" end,
  env_from = function(task) return addresses(task:get_from("smtp"))[1] or "" end,
  from_name = function(task) local from = task:get_from("mime"); return from and from[1] and from[1].name or "" end,
  rcpts = function(task) return addresses(task:get_recipients("smtp")) end,
  ip = function(task) local ip = task:get_from_ip(); return ip and ip:is_valid() and tostring(ip) or "" end,
  auth_user = function(task) return task:get_user() or "" end,
  hostname = function(task) local h = task:get_hostname() or ""; return h == "unknown" and "" or h:lower() end,
  helo = function(task) return (task:get_helo() or ""):lower() end,
  country = function(task) return tostring(task:get_mempool():get_variable("country") or ""):upper() end,
  languages = function(task)
    local out = {}
    for _, part in ipairs(task:get_text_parts() or {}) do
      local lang = part:get_language()
      if lang and lang ~= "" then out[#out + 1] = lang end
    end
    return out
  end,
  size = function(task) return task:get_size() or 0 end,
  subject = function(task) return task:get_header("Subject") or "" end,
  headers = function(task)
    return setmetatable({}, { __index = function(cache, name)
      local out = {}
      for _, h in ipairs(task:get_header_full(name) or {}) do out[#out + 1] = h.decoded or h.value or "" end
      rawset(cache, name, out)
      return out
    end })
  end,
  body = read_text,
  attachments = read_attachments,
  url_hosts = function(task)
    local out, seen = {}, {}
    for i, url in ipairs(task:get_urls({ "http", "https", "ftp" }) or {}) do
      if i > MAX_URLS then break end
      local host = (url:get_host() or ""):lower()
      if host ~= "" and not seen[host] then seen[host] = true; out[#out + 1] = host end
    end
    return out
  end,
  url_count = function(task) return #(task:get_urls({ "http", "https", "ftp" }) or {}) end,
  now = function()
    local ts = os.time()
    local t = os.date("*t", ts)
    return { ts = ts, day = (t.wday + 5) % 7 + 1, minute = t.hour * 60 + t.min }
  end,
  looped = function(task)
    for _, h in ipairs(task:get_header_full(LOOP_HEADER) or {}) do
      if (h.decoded or ""):match("^%s*(%x+)%s*$") == loop_token(task) then return true end
    end
    return false
  end,
}

-- Règles d'un message interne : les siennes ; pour un message qui part aussi à l'extérieur, celles qui arrêtent un danger, puis les sortantes.
local function internal_rules(kind)
  if kind == "all" then return conf.internal or {} end
  local rules = {}
  for _, rule in ipairs(conf.internal or {}) do if rule.disposition == "quarantine" then rules[#rules + 1] = rule end end
  for _, rule in ipairs(conf.outbound or {}) do rules[#rules + 1] = rule end
  return rules
end

local function facts_of(task, way)
  local base = setmetatable({ outbound = way == "out" }, { __index = function(_, key)
    local read = READERS[key]
    if not read then return nil end
    local good, value = pcall(read, task)
    if good then return value end
    rspamd_logger.errx(task, "spambuntu_rules : lecture impossible (%s : %s)", key, value)
    return nil
  end })
  return lib.facts(base, conf, lists)
end

-- ------------------------------------------------------------------------- application

-- Empreintes SHA-256 des pièces à retirer : le composant qui réécrit les messages s'en charge après les règles.
local function strip_digests(facts, strip)
  local out, exts = {}, {}
  for _, e in ipairs(strip.exts) do exts[e] = true end
  local current
  for _, a in ipairs(facts.attachments or {}) do
    if a.part then current = { part = a.part, hit = strip.all, list = {} } end
    local ext = (a.name or ""):lower():match("%.([^.%s/\\]+)%s*$")
    if current and ((ext and exts[ext]) or (a.ext and exts[a.ext])) then current.hit = true end
    if current and current.hit and not current.done then
      current.done = true
      local h = hash.create_specific("sha256")
      h:update(current.part:get_content())
      out[#out + 1] = h:hex()
    end
  end
  return out
end

local function request_changes(task, facts, plan)
  local pool = task:get_mempool()
  if plan.prefix ~= "" then pool:set_variable("spambuntu_subject_prefix", plan.prefix) end
  if plan.banner then pool:set_variable("spambuntu_banner", plan.banner) end
  if plan.strip.all or #plan.strip.exts > 0 then
    local digests, seen = {}, {}
    local parser = ucl.parser()
    local before = pool:get_variable("spambuntu_strip")
    if before and parser:parse_string(tostring(before)) then
      for _, d in ipairs(parser:get_object() or {}) do if not seen[d] then seen[d] = true; digests[#digests + 1] = d end end
    end
    for _, d in ipairs(strip_digests(facts, plan.strip)) do if not seen[d] then seen[d] = true; digests[#digests + 1] = d end end
    if #digests > 0 then pool:set_variable("spambuntu_strip", '["' .. table.concat(digests, '","') .. '"]') end
  end
end

local function evaluate(task)
  if task:has_pre_result() then return end
  local way = direction(task)
  local test = task:get_request_header(TEST_HEADER)
  if not way then return end
  local inside = way == "out" and internal_lib.kind(task, nodes)
  local rules = inside and internal_rules(inside) or way == "out" and (conf.outbound or {}) or conf.rules
  local facts = facts_of(task, way)
  local result = lib.evaluate(rules, facts)
  local plan = lib.plan(result, facts, conf)

  if test then
    -- Message d'essai : rien n'est appris ni journalisé ; le détail de chaque règle est rendu à la console.
    task:append_message(ucl.to_format({
      direction = way, scores = facts.scores, final = result.final and result.final.id or "", discard = plan.discard or false,
      looped = facts.looped or false, quarantine_enabled = conf.quarantine_enabled,
      rules = lib.trace(rules, way == "out" and conf.off_out or conf.off, facts),
    }, "json-compact"), "spambuntu_rules")
  end
  if #plan.seen > 0 then task:insert_result("SPAMBUNTU_RULE_SEEN", 0.0, unpack(plan.seen)) end
  if way == "out" and #result.matched == 0 then return end            -- courrier sortant : sans règle, rien ne change
  if #plan.options > 0 then task:insert_result("SPAMBUNTU_RULE", 0.0, unpack(plan.options)) end
  if plan.action then
    local message = result.final.id
    if plan.action == "reject" then message = plan.message or REJECT_MESSAGE
    elseif plan.action == "soft reject" then message = plan.message or DEFER_MESSAGE end
    task:set_pre_result(plan.action, message, "spambuntu_rules")
  end
  request_changes(task, facts, plan)
  if plan.loop_mark then plan.add[LOOP_HEADER] = loop_token(task) end
  -- Une table vide passe pour une liste : les en-têtes ajoutés ensuite par d'autres modules (repère, réécriture) seraient perdus.
  local reply = { add_headers = next(plan.add) and plan.add or nil, remove_headers = plan.remove }
  if #plan.add_rcpt > 0 then reply.add_rcpt = plan.add_rcpt end
  if #plan.del_rcpt > 0 then reply.del_rcpt = plan.del_rcpt end
  -- Suppression sans avis : Rspamd 3.8 n'a pas d'action « discard », mais sa réponse milter l'accepte à côté d'un rejet.
  -- Postfix répond 250 à l'expéditeur, ne livre rien et écrit « milter-discard » dans son journal.
  if plan.discard then reply.reject = "discard" end
  task:set_milter_reply(reply)
end

local id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_RULES",
  type = "postfilter",
  priority = 20,
  flags = "nostat",
  callback = function(task)
    local good, err = pcall(evaluate, task)
    if not good then rspamd_logger.errx(task, "spambuntu_rules : évaluation impossible (%s)", err) end
  end,
})
for name, text in pairs({
  SPAMBUNTU_RULE = "Règle de filtrage appliquée (identifiant, dossier, accès, scores par classe)",
  SPAMBUNTU_RULE_SEEN = "Autres règles satisfaites (poursuivre ou observation)",
}) do
  rspamd_config:register_symbol({ name = name, type = "virtual", parent = id, score = 0.0, description = text })
end
rspamd_logger.infox(rspamd_config, "spambuntu_rules : %s règles entrantes, %s sortantes", #conf.rules, #(conf.outbound or {}))
