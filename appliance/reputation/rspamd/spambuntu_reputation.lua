-- Spambuntu : contrôles de connexion (observation ou points), limites horaires, pays et réseaux, ancienneté des domaines,
-- premier contact. Chargé par Rspamd (rspamd.local.lua) ; réglages écrits par les sections « smtp » et « reputation ».
--
-- Aucun contrôle ne décide du sort d'un message, sauf les limites horaires, qui diffèrent (erreur temporaire). Une politique
-- (« quarantaine », « rejeter », « marquer ») est demandée au moteur de règles par un symbole SPAMBUNTU_POLICY_*_REP.
-- Le module « ratelimit » de Rspamd n'est pas utilisé : il ne compte pas les messages dont un autre module a fixé l'action, ce que
-- le moteur de règles fait pour tous.
local ucl = require "ucl"
local lua_redis = require "lua_redis"
local lua_maps = require "lua_maps"
local rspamd_http = require "rspamd_http"
local rspamd_logger = require "rspamd_logger"
local rspamd_util = require "rspamd_util"
local hash = require "rspamd_cryptobox_hash"

local LIB_PATH = "/etc/rspamd/spambuntu/reputation_lib.lua"
local SMTP_CONF, REP_CONF = "/etc/rspamd/local.d/spambuntu-smtp.json", "/etc/rspamd/local.d/spambuntu-reputation.json"
local AGE_URL = "http://127.0.0.1:11344/age"
local MAX_DOMAINS, MAX_RCPTS = 12, 50
local LIMIT_MESSAGE = "Rate limit exceeded, please try again later"

local ok, lib = pcall(dofile, LIB_PATH)
if not ok or type(lib) ~= "table" then
  rspamd_logger.errx(rspamd_config, "spambuntu_reputation : bibliothèque illisible (%s)", LIB_PATH)
  return
end

local function read(path)
  local parser = ucl.parser()
  if not parser:parse_file(path) then return {} end
  local obj = parser:get_object()
  return type(obj) == "table" and obj or {}
end

local smtp, rep = read(SMTP_CONF), read(REP_CONF)
local redis_params = lua_redis.parse_redis_server("spambuntu_reputation")

local function set_of(list)
  local out = {}
  for _, v in ipairs(list or {}) do out[tostring(v):lower()] = true end
  return out
end

local function radix(list, what)
  if type(list) ~= "table" or #list == 0 then return nil end
  return lua_maps.map_add_from_ucl(list, "radix", "spambuntu : " .. what)
end

local allow_ips, block_ips = radix(smtp.allow, "adresses acceptées"), radix(smtp.block, "adresses bloquées")
local exempt_ips = radix(smtp.exempt_ips, "exemptions des limites")
local own_names, exempt_names = set_of(smtp.names), set_of(smtp.exempt_names)

local function client_ip(task)
  local ip = task:get_from_ip()
  return ip and ip:is_valid() and ip or nil
end

local function is_internal(task)
  if task:get_user() then return true end
  local ip = client_ip(task)
  return ip ~= nil and ip:is_local()
end

local function in_radix(map, ip) return map ~= nil and ip ~= nil and map:get_key(ip) and true or false end

local function first_address(list)
  local a = list and list[1]
  return a and a.addr and a.addr ~= "" and a.addr:lower() or nil
end

-- Une erreur dans un contrôle ne doit jamais empêcher l'analyse du message.
local function guarded(name, fn)
  return function(task)
    local good, err = pcall(fn, task)
    if not good then rspamd_logger.errx(task, "spambuntu_reputation : %s impossible (%s)", name, err) end
  end
end

-- ------------------------------------------------------------------ politiques

local POLICY = { reject = "SPAMBUNTU_POLICY_REJECT_REP", quarantine = "SPAMBUNTU_POLICY_QUARANTINE_REP", tag = "SPAMBUNTU_POLICY_TAG_REP" }
local function apply_policy(task, mode, reason)
  if POLICY[mode] then task:insert_result(POLICY[mode], 0.0, lib.clean(reason, 120)) end
end

-- ------------------------------------------------------------------ contrôles de connexion (observation, points)

local by_kind = {}
for symbol, def in pairs(smtp.checks or {}) do
  by_kind[def.kind] = { symbol = symbol, points = tonumber(def.points) or 0 }
end

local function hit(task, kind, detail)
  local def = by_kind[kind]
  if def then task:insert_result(def.symbol, def.points, lib.clean(detail)) end
end

local NO_RECORD = { ["requested record is not found"] = true, ["no records with this name"] = true }

-- Nom inverse : absent, ou présent mais qui ne mène pas à l'adresse du client. Une panne DNS ne compte pas.
local function check_rdns(task, ip)
  if not (by_kind.rdns_missing or by_kind.rdns_mismatch) then return end
  local known = task:get_hostname()
  if known and known ~= "" and known ~= "unknown" then return end                 -- déjà vérifié dans les deux sens par Postfix
  task:get_resolver():resolve_ptr({ task = task, name = tostring(ip), callback = function(_, _, names, err)
    if err then
      if NO_RECORD[err] then hit(task, "rdns_missing", tostring(ip)) end
      return
    end
    local pending, matched, failed = 0, false, false
    local kind = ip:get_version() == 6 and "aaaa" or "a"
    for i = 1, math.min(#(names or {}), 3) do
      local name = tostring(names[i])
      pending = pending + 1
      task:get_resolver():resolve(kind, { task = task, name = name, callback = function(_, _, addresses, dns_err)
        pending = pending - 1
        if dns_err and not NO_RECORD[dns_err] then failed = true end
        for _, a in ipairs(addresses or {}) do
          if tostring(a) == tostring(ip) then matched = true end
        end
        if pending == 0 and not matched and not failed then hit(task, "rdns_mismatch", name) end
      end })
    end
  end })
end

local function check_sender_domain(task)
  if not by_kind.sender_domain then return end
  local from = task:get_from("smtp")
  local domain = from and from[1] and from[1].domain
  if not domain or domain == "" then return end
  task:get_resolver():resolve_mx({ task = task, name = domain, callback = function(_, _, mx, err)
    if not err and mx and #mx > 0 then return end
    if err and not NO_RECORD[err] then return end
    task:get_resolver():resolve_a({ task = task, name = domain, callback = function(_, _, a, a_err)
      if (a and #a > 0) or (a_err and not NO_RECORD[a_err]) then return end
      task:get_resolver():resolve("aaaa", { task = task, name = domain, callback = function(_, _, six, six_err)
        if (six and #six > 0) or (six_err and not NO_RECORD[six_err]) then return end
        hit(task, "sender_domain", domain)
      end })
    end })
  end })
end

local smtp_id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_SMTP_CHECK", type = "callback", score = 0.0, flags = "empty,nostat",
  callback = guarded("contrôle de connexion", function(task)
    local ip = client_ip(task)
    if is_internal(task) or in_radix(allow_ips, ip) or not next(by_kind) then return end
    if in_radix(block_ips, ip) then hit(task, "blocked_ip", tostring(ip)) end
    local kind = lib.helo_kind(task:get_helo(), own_names)
    if kind then hit(task, "helo_" .. kind, task:get_helo() or "") end
    if ip then check_rdns(task, ip) end
    check_sender_domain(task)
  end),
})
for _, def in pairs(by_kind) do
  rspamd_config:register_symbol({ name = def.symbol, type = "virtual", parent = smtp_id, score = 1.0, group = "spambuntu_reputation" })
end

-- ------------------------------------------------------------------ limites horaires

-- Fenêtre glissante d'une heure. Un message refusé n'est pas compté : l'expéditeur retrouve son débit dès que la fenêtre avance.
local LIMIT_SCRIPT = [[
local previous = tonumber(redis.call('GET', KEYS[2]) or '0')
local current = tonumber(redis.call('GET', KEYS[1]) or '0')
local used = previous * tonumber(ARGV[1]) + current + tonumber(ARGV[2])
if used > tonumber(ARGV[3]) and ARGV[4] == 'defer' then return {1, math.floor(used)} end
redis.call('INCRBY', KEYS[1], ARGV[2])
redis.call('EXPIRE', KEYS[1], 7300)
if used > tonumber(ARGV[3]) then return {1, math.floor(used)} end
return {0, math.floor(used)}
]]

local limits = type(smtp.limits) == "table" and smtp.limits or {}
if redis_params and next(limits) then
  local script = lua_redis.add_redis_script(LIMIT_SCRIPT, redis_params)
  local mode = smtp.limit_mode == "observe" and "observe" or "defer"

  local function check(task, name, value, increment)
    local limit = tonumber(limits[name])
    if not limit or not value or value == "" then return end
    local slot, share = lib.window(rspamd_util.get_time())
    local base = "sbrl:" .. name .. ":" .. hash.create(value):hex():sub(1, 24) .. ":"
    lua_redis.exec_redis_script(script, { task = task, is_write = true, key = base }, function(err, data)
      if err or type(data) ~= "table" then
        rspamd_logger.errx(task, "spambuntu_reputation : limite %s non vérifiée (%s)", name, err)
        return
      end
      if tonumber(data[1]) ~= 1 then return end
      local detail = name .. ":" .. tostring(data[2]) .. "/" .. tostring(limit)
      task:insert_result("SPAMBUNTU_RATELIMIT", 0.0, detail, lib.clean(value))
      rspamd_logger.infox(task, "spambuntu_reputation : limite dépassée (%s, %s)", detail, value)
      if mode == "defer" then task:set_pre_result("soft reject", LIMIT_MESSAGE, "spambuntu_reputation") end
    end, { base .. slot, base .. (slot - 1) }, { string.format("%.4f", share), tostring(increment), tostring(limit), mode })
  end

  local limit_id = rspamd_config:register_symbol({
    name = "SPAMBUNTU_LIMITS", type = "prefilter", priority = 6, flags = "empty,nostat",
    callback = guarded("limite horaire", function(task)
      local ip, internal = client_ip(task), is_internal(task)
      if task:get_queue_id() == nil and task:get_ip() == nil then return end       -- essai par rspamc
      if in_radix(allow_ips, ip) or in_radix(exempt_ips, ip) then return end
      local sender = first_address(task:get_from("smtp"))
      if lib.listed(sender, exempt_names) then return end
      if internal then
        if smtp.limit_internal then check(task, "sender_messages", sender, 1) end
        return
      end
      local rcpts = task:get_recipients("smtp") or {}
      if ip then
        check(task, "ip_messages", tostring(ip), 1)
        check(task, "ip_recipients", tostring(ip), math.max(#rcpts, 1))
      end
      check(task, "sender_messages", sender, 1)
      for i = 1, math.min(#rcpts, MAX_RCPTS) do
        local rcpt = (rcpts[i].addr or ""):lower()
        if not lib.listed(rcpt, exempt_names) then check(task, "recipient_messages", rcpt, 1) end
      end
    end),
  })
  rspamd_config:register_symbol({ name = "SPAMBUNTU_RATELIMIT", type = "virtual", parent = limit_id, score = 0.0, group = "spambuntu_reputation" })
end

-- ------------------------------------------------------------------ greylisting

-- Le module « greylist » de Rspamd ne retient que les messages dont l'action est déjà défavorable : un premier drapeau lui demande
-- de juger sur le score seul (greylist_min_score), un second laisse passer les expéditeurs exemptés. Un domaine n'est exempté que s'il
-- est prouvé : nom inverse vérifié par Postfix, ou domaine d'enveloppe confirmé par SPF.
if smtp.greylist then
  local exempt = set_of(smtp.greylist_exempt)
  rspamd_config:register_symbol({
    name = "SPAMBUNTU_GREYLIST", type = "prefilter", priority = 4, flags = "empty,nostat",
    callback = guarded("greylisting", function(task)
      if not is_internal(task) then task:get_mempool():set_variable("grey_greylisted_required", "true") end
    end),
  })
  if next(exempt) then
    rspamd_config:register_symbol({
      name = "SPAMBUNTU_GREYLIST_EXEMPT", type = "postfilter", priority = 3, flags = "empty,nostat",
      callback = guarded("exemption du greylisting", function(task)
        local host, from = task:get_hostname(), first_address(task:get_from("smtp"))
        if (host and lib.listed(host, exempt)) or (task:has_symbol("R_SPF_ALLOW") and lib.listed(from, exempt)) then
          task:get_mempool():set_variable("grey_whitelisted", "exemption")
        end
      end),
    })
  end
end

-- ------------------------------------------------------------------ pays, réseaux (module « asn »), ancienneté des domaines

local countries, networks = rep.countries or {}, rep.asns or {}
local age = type(rep.age) == "table" and rep.age or { mode = "off" }
local skip_age = set_of(age.exempt)
for name in pairs(own_names) do skip_age[name] = true end

local function rule_hit(task, rule, symbol, detail)
  local points = rule.mode == "score" and tonumber(rule.points) or 0
  task:insert_result(symbol, points, detail)
  apply_policy(task, rule.mode, detail)
end

local function origin(task)
  local pool = task:get_mempool()
  local country, asn = pool:get_variable("country"), pool:get_variable("asn")
  local rule = lib.match_rule(countries, country)
  if rule then rule_hit(task, rule, "SPAMBUNTU_COUNTRY", "pays:" .. lib.clean(country)) end
  rule = lib.match_rule(networks, asn)
  if rule then rule_hit(task, rule, "SPAMBUNTU_ASN", "AS" .. lib.clean(asn)) end
end

-- Domaines à dater : expéditeur (affiché, enveloppe, réponse) puis liens. { {name = "x.test", role = "expediteur"}, ... }
local function domains_of(task)
  local out, seen = {}, {}
  local function add(domain, role)
    if not domain or domain == "" or #out >= MAX_DOMAINS then return end
    local d = rspamd_util.get_tld(tostring(domain):lower())
    if d and d:find(".", 1, true) and not seen[d] and not skip_age[d] and not d:match("^[%d%.]+$") then
      seen[d] = true
      out[#out + 1] = { name = d, role = role }
    end
  end
  for _, kind in ipairs({ "mime", "smtp" }) do
    local from = task:get_from(kind)
    if from and from[1] then add(from[1].domain, "expediteur") end
  end
  local reply = task:get_header("Reply-To")
  if reply then add(tostring(reply):match("@([%w%.%-]+)"), "reponse") end
  if age.links then
    for _, url in ipairs(task:get_urls({ "http", "https" }) or {}) do add(url:get_tld() or url:get_host(), "lien") end
  end
  return out
end

local function domain_age(task)
  if age.mode ~= "observe" and age.mode ~= "score" then return end
  local list = domains_of(task)
  if #list == 0 then return end
  local names = {}
  for _, d in ipairs(list) do names[#names + 1] = d.name end
  rspamd_http.request({
    task = task, url = AGE_URL, method = "POST", body = ucl.to_format({ domains = names }, "json-compact"), mime_type = "application/json",
    timeout = (tonumber(age.wait) or 1) + 0.7,
    callback = function(err, code, body)
      if err or code ~= 200 then return end                                        -- service absent : le message continue
      local parser = ucl.parser()
      if not parser:parse_string(tostring(body)) then return end
      local ages = (parser:get_object() or {}).ages
      if type(ages) ~= "table" then return end
      local hits, youngest = {}, nil
      for _, d in ipairs(list) do
        local days = tonumber(ages[d.name])
        local tier = days and lib.tier(days, age.tiers)
        if tier then
          local h = { days = days, points = tonumber(tier.points) or 0, role = d.role, detail = d.role .. ":" .. lib.clean(d.name) .. ":" .. math.floor(days) .. "j" }
          hits[#hits + 1] = h
          if not youngest or days < youngest.days then youngest = h end
        end
      end
      if not youngest then return end
      -- Un seul domaine (le plus récent) pèse ; les autres restent visibles à 0 point.
      for _, h in ipairs(hits) do task:insert_result("SPAMBUNTU_NEW_DOMAIN", (h == youngest and age.mode == "score") and h.points or 0.0, h.detail) end
      if age.action and youngest.role ~= "lien" and youngest.days < (tonumber(age.action_days) or 0) then
        apply_policy(task, age.action, "domaine_recent:" .. youngest.detail)
      end
    end,
  })
end

local rep_id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_REPUTATION", type = "callback", score = 0.0, flags = "empty,nostat",
  callback = guarded("réputation", function(task)
    if is_internal(task) or in_radix(allow_ips, client_ip(task)) then return end
    origin(task)
    domain_age(task)
  end),
})
for _, name in ipairs({ "SPAMBUNTU_COUNTRY", "SPAMBUNTU_ASN", "SPAMBUNTU_NEW_DOMAIN" }) do
  rspamd_config:register_symbol({ name = name, type = "virtual", parent = rep_id, score = 1.0, group = "spambuntu_reputation" })
end
for _, name in pairs(POLICY) do
  rspamd_config:register_symbol({ name = name, type = "virtual", parent = rep_id, score = 0.0, group = "spambuntu_reputation" })
end

-- ------------------------------------------------------------------ premier contact

local contact = type(rep.first_contact) == "table" and rep.first_contact or {}
if redis_params and contact.enabled then
  local ttl = tostring(math.floor((tonumber(contact.days) or 180) * 86400))
  local warmup = (tonumber(contact.warmup) or 0) * 86400
  local SINCE = "sbfc:since"
  local function key(...)
    return "sbfc:" .. hash.create(table.concat({ ... }, "|")):hex():sub(1, 24)
  end

  local function write(task, command, args)
    lua_redis.redis_make_request(task, redis_params, args[1], true, function(err)
      if err then rspamd_logger.errx(task, "spambuntu_reputation : premier contact non enregistré (%s)", err) end
    end, command, args)
  end

  local contact_id = rspamd_config:register_symbol({
    name = "SPAMBUNTU_FIRST_CONTACT_CHECK", type = "callback", score = 0.0, flags = "empty,nostat",
    callback = guarded("premier contact", function(task)
      if is_internal(task) then return end
      local sender, rcpts = first_address(task:get_from("mime")), task:get_recipients("smtp") or {}
      if not sender or #rcpts == 0 then return end
      local keys = { SINCE, key("org", sender) }
      for i = 1, math.min(#rcpts, MAX_RCPTS) do keys[#keys + 1] = key("rcpt", sender, (rcpts[i].addr or ""):lower()) end
      lua_redis.redis_make_request(task, redis_params, keys[2], false, function(err, data)
        if err or type(data) ~= "table" then return end
        local function present(v) return v ~= nil and type(v) ~= "userdata" end
        local now, since = rspamd_util.get_time(), present(data[1]) and tonumber(data[1]) or nil
        if not since then
          write(task, "SETNX", { SINCE, tostring(math.floor(now)) })
          since = now
        end
        if now - since < warmup then return end                                    -- période d'apprentissage silencieuse
        if not present(data[2]) then
          task:insert_result("SPAMBUNTU_FIRST_CONTACT", 0.0, "organisation")
          return
        end
        for i = 3, #keys do
          if not present(data[i]) then
            task:insert_result("SPAMBUNTU_FIRST_CONTACT", 0.0, "destinataire")
            return
          end
        end
      end, "MGET", keys)
    end),
  })
  rspamd_config:register_symbol({ name = "SPAMBUNTU_FIRST_CONTACT", type = "virtual", parent = contact_id, score = 0.0, group = "spambuntu_reputation" })

  local DELIVERED = { ["no action"] = true, ["add header"] = true, ["rewrite subject"] = true }
  rspamd_config:register_symbol({
    name = "SPAMBUNTU_FIRST_CONTACT_SAVE", type = "idempotent", flags = "empty,nostat,explicit_disable,ignore_passthrough",
    callback = guarded("enregistrement du contact", function(task)
      if not DELIVERED[task:get_metric_action()] then return end
      local sender, rcpts = first_address(task:get_from("mime")), task:get_recipients("smtp") or {}
      if not sender then return end
      local internal = is_internal(task)
      for i = 1, math.min(#rcpts, MAX_RCPTS) do
        local rcpt = (rcpts[i].addr or ""):lower()
        -- Message sortant : la personne à qui l'on écrit devient un correspondant connu.
        local outside, inside = internal and rcpt or sender, internal and sender or rcpt
        if internal or i == 1 then write(task, "SETEX", { key("org", outside), ttl, "1" }) end
        write(task, "SETEX", { key("rcpt", outside, inside), ttl, "1" })
      end
    end),
  })
end

-- ------------------------------------------------------------------ apprentissage automatique

-- Rspamd n'apprend pas d'un message dont l'action a été fixée par un autre module, ce que le moteur de règles fait pour tous. Ce
-- verdict, propre au filtre bayésien et au réseau neuronal, regarde le score et exige que la règle retenue aille dans le même sens.
local learn = type(rep.learn) == "table" and rep.learn or nil
if learn then
  local lua_verdict = require "lua_verdict"
  local UNWANTED = { ["reject"] = true, ["quarantine"] = true, ["add header"] = true, ["rewrite subject"] = true }
  local function verdict(task)
    local _, _, _, module = task:has_pre_result()
    if module and module ~= "spambuntu_rules" then return "passthrough" end
    local result, action = task:get_metric_result(), task:get_metric_action()
    if not result then return "uncertain" end
    if result.score >= learn.spam and result.npositive > 1 and UNWANTED[action] then return "spam", result.score end
    if result.score <= learn.ham and action == "no action" then return "ham", result.score end
    return "uncertain", result.score
  end
  lua_verdict.set_verdict_function(verdict, "bayes")
  lua_verdict.set_verdict_function(verdict, "neural")
end

rspamd_logger.infox(rspamd_config, "spambuntu_reputation : contrôles chargés")
