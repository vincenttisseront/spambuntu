-- Modules Lua chargés dans un Rspamd simulé : ce qu'ils demandent aux services locaux face à un message piégé ou à des moteurs lents.
-- Exécuté par tests/test_lua_modules.py (lua5.1 ou luajit) ; argument : répertoire « appliance ».
local ROOT = arg[1]
local failures = {}
local function check(ok, what) if not ok then failures[#failures + 1] = what end end

-- ------------------------------------------------------------------ Rspamd simulé
local requests, symbols, NOW = {}, {}, 1000
local function json(v)
  if type(v) == "table" then
    local out = {}
    if #v > 0 or next(v) == nil then for _, x in ipairs(v) do out[#out + 1] = json(x) end return "[" .. table.concat(out, ",") .. "]" end
    for k, x in pairs(v) do out[#out + 1] = string.format("%q", k) .. ":" .. json(x) end
    return "{" .. table.concat(out, ",") .. "}"
  end
  return type(v) == "string" and string.format("%q", v) or tostring(v)
end
ANSWERS, ANSWER = {}, nil                                              -- réponses simulées des services : texte -> objet
local CONF = { enabled = true, mode = "enforce", timeout = 20.0, rewrite = true,
               nodes = { { address = "10.0.0.5", domains = { "exemple.fr" } }, { address = "10.0.0.6", domains = { "autre.fr" } } } }
local modules = {
  ucl = { parser = function() return { parse_file = function() return true end, parse_string = function(_, s) return ANSWERS[s] and true or false end, get_object = function() return ANSWER or CONF end } end, to_format = json },
  rspamd_logger = setmetatable({}, { __index = function() return function() end end }),
  rspamd_util = { encode_base64 = function(s) return string.rep("x", math.ceil(#s / 3) * 4) end, get_time = function() return NOW end, get_tld = function(d) return d:match("([^.]+%.[^.]+)$") or d end },
  rspamd_cryptobox_hash = { create_specific = function() local v = ""; return { update = function(_, s) v = v .. s end, hex = function() return "sha:" .. v end } end },
  rspamd_http = { request = function(r) requests[#requests + 1] = r end },
}
local real_require, real_dofile = require, dofile
require = function(name) return modules[name] or real_require(name) end
dofile = function(path) return real_dofile((path:gsub("^/etc/rspamd/spambuntu/", function() return ROOT .. (path:find("links_lib") and "/links/rspamd/" or path:find("sender_lib") and "/ai/rspamd/" or "/mail/rspamd/") end))) end
unpack = unpack or table.unpack
rspamd_config = setmetatable({}, { __index = {
  register_symbol = function(_, def) if def.callback then symbols[def.name] = def end return 1 end,
  set_metric_symbol = function() end, register_dependency = function() end, add_condition = function() end, add_post_init = function() end,
} })
for _, file in ipairs({ "files/rspamd/spambuntu_files.lua", "links/rspamd/spambuntu_links.lua", "links/rspamd/spambuntu_rewrite.lua", "sandbox/rspamd/spambuntu_sandbox.lua",
                        "ai/rspamd/spambuntu_sender.lua", "ai/rspamd/spambuntu_ai.lua", "archive/rspamd/spambuntu_archive.lua" }) do real_dofile(ROOT .. "/" .. file) end
local internal = real_dofile(ROOT .. "/mail/rspamd/internal_lib.lua")
local nodes = internal.load()

local function task(m)
  local pool, part = {}, { is_multipart = function() return false end, get_type = function() return "application", "zip" end, get_filename = function() return "a.zip" end,
                           is_attachment = function() return true end, is_text = function() return false end, is_image = function() return false end }
  local ip = { is_valid = function() return true end, is_local = function() return false end }
  setmetatable(ip, { __tostring = function() return "203.0.113.10" end })
  return {
    get_user = function() end, get_from_ip = function() return ip end, has_symbol = function() return false end, get_symbol = function() end, get_symbols_all = function() return m.symbols or {} end,
    get_from = function(_, kind) return { { addr = kind == "mime" and m.from or "a@b.fr" } } end, get_recipients = function() return m.rcpts or {} end,
    get_message_id = function() return m.mid or "x@y" end, get_queue_id = function() return "ABCDEF12" end, get_uid = function() return "u" end, get_parts = function() return { part } end,
    get_content = function() return "contenu" end, get_size = function() return 7 end, get_metric_action = function() return "no action" end, get_metric_score = function() return { 1, 15 } end,
    has_pre_result = function() return false end, get_request_header = function() end, cache_set = function() end, insert_result = function() end, set_milter_reply = function() end,
    get_mempool = function() return { get_variable = function(_, k) return pool[k] end, set_variable = function(_, k, v) pool[k] = v end } end,
    get_timeval = function() return m.start or NOW end, get_header = function() end,
  }
end

-- ------------------------------------------------------------------ contexte de l'expéditeur : adresse prouvée, signaux gardés au journal
do
  requests = {}
  local t, seen, util = task({}), {}, modules.rspamd_util
  t.get_from = function(_, kind) return { kind == "mime" and { addr = "x@pirate.test", name = "alice@partenaire.test" } or { addr = "x@pirate.test" } } end
  t.insert_result = function(_, name, _, option) seen[name] = option or "" end
  local encode = util.encode_base64
  util.encode_base64 = function(s) return s end
  symbols.SPAMBUNTU_SENDER.callback(t)
  util.encode_base64 = encode
  local meta = requests[1] and requests[1].headers["X-Spambuntu-Meta"] or ""
  check(meta:find('"author":"x@pirate.test"', 1, true), "contexte : l'adresse lue par Rspamd n'est pas transmise")
  ANSWERS.fraude, ANSWER = true, { mode = "active", signals = { { code = "THREAD_NAME", text = "a", publish = false }, { code = "NEW_IBAN", text = "b" } } }
  if requests[1] then requests[1].callback(nil, 200, "fraude") end
  ANSWERS.fraude, ANSWER = nil, nil
  check(seen.SPAMBUNTU_SENDER_NEW_IBAN and not seen.SPAMBUNTU_SENDER_THREAD_NAME and seen.SPAMBUNTU_SENDER_MONITOR == "THREAD_NAME", "contexte : un signal réservé au journal est publié")
end

-- ------------------------------------------------------------------ archive : le message suit son cours, l'échec est dit, un service muet n'est pas attendu à chaque fois
do
  local function send(m, action, rule)
    requests = {}
    local t, seen = task(m or {}), {}
    t.insert_result = function(_, name, _, option) seen[#seen + 1] = name .. "=" .. tostring(option) end
    t.get_metric_action = function() return action or "no action" end
    t.get_symbol = function() return rule and { { options = rule } } or nil end
    symbols.SPAMBUNTU_ARCHIVE_COPY.callback(t)
    return requests[1], seen
  end
  local r, seen = send()
  check(r and r.body[1]:find('"dir":"in"', 1, true) and r.body[1]:sub(-1) == "\n" and r.body[2] == "contenu", "archive : demande inattendue")
  r.callback(nil, 200, '{"ok": true, "state": "ok", "n": 3}')
  check(seen[1] == "SPAMBUNTU_ARCHIVE=ok", "archive : succès non inscrit")
  r, seen = send()
  r.callback(nil, 507, "{}")
  check(seen[1] == "SPAMBUNTU_ARCHIVE=echec:plus de place", "archive : disque plein non inscrit")
  r, seen = send(nil, "reject")
  check(not r and #seen == 0, "archive : un message refusé est archivé")
  r = send(nil, "reject", { "regle", "do:discard" })
  check(r and r.body[1]:find("discard", 1, true), "archive : un message accepté puis supprimé n'est pas archivé")
  r, seen = send()
  r.callback("connection refused")
  check(seen[1] == "SPAMBUNTU_ARCHIVE=echec:service indisponible" and send(), "archive : service arrêté")
  r = send()
  NOW = NOW + 9
  r.callback("timeout")
  r, seen = send()
  check(not r and seen[1] == "SPAMBUNTU_ARCHIVE=echec:service muet", "archive : chaque message attend un service muet")
  NOW = NOW + 61
  check(send(), "archive : pas de nouvel essai après une pause")
  NOW = 1000
end

-- ------------------------------------------------------------------ un en-tête HTTP de plus de 64 Ko est refusé par les services : aucune analyse
local rcpts = {}
for i = 1, 1000 do rcpts[i] = { addr = string.rep("a", 60) .. i .. "@exemple.fr" } end
local names = {}
for i = 1, 300 do names[i] = { name = "SYMBOLE_NUMERO_" .. i, score = 1 } end
local big = { mid = string.rep("a", 90000) .. "@x", from = string.rep("b", 90000) .. "@expediteur.test", rcpts = rcpts, symbols = names }
for _, name in ipairs({ "SPAMBUNTU_FILES", "SPAMBUNTU_URL", "SPAMBUNTU_REWRITE", "SPAMBUNTU_SANDBOX", "SPAMBUNTU_SENDER", "SPAMBUNTU_AI" }) do
  requests = {}
  symbols[name].callback(task(big))
  check(#requests == 1, name .. " : aucune demande au service")
  for header, value in pairs(requests[1] and requests[1].headers or {}) do check(#value < 65000, name .. " : en-tête " .. header .. " de " .. #value .. " octets") end
end

-- ------------------------------------------------------------------ adresse affichée prouvée : la signature d'un autre domaine ne compte pas
local sender = dofile("/etc/rspamd/spambuntu/sender_auth.lua")
local function proven(names, dkim, from, env)
  return sender.authenticated({
    has_symbol = function(_, n) return names[n] or false end, get_symbol = function(_, n) return n == "DKIM_TRACE" and { { options = dkim } } or nil end,
    get_from = function(_, kind) return kind == "mime" and from or { { addr = env or "x@attaquant.test" } } end,
  })
end
local boss = { { addr = "pdg@exemple.fr" } }
check(proven({ DMARC_POLICY_ALLOW = true }, {}, boss), "DMARC conforme")
check(not proven({ R_DKIM_ALLOW = true, R_SPF_ALLOW = true }, { "attaquant.test:+" }, boss), "signature et SPF d'un autre domaine")
check(proven({ R_DKIM_ALLOW = true }, { "attaquant.test:+", "news.exemple.fr:+" }, boss), "signature alignée")
check(not proven({ R_DKIM_REJECT = true }, { "exemple.fr:-" }, boss), "signature fausse")
check(proven({ R_SPF_ALLOW = true }, {}, boss, "retour@news.exemple.fr"), "SPF aligné")
check(not proven({ DMARC_POLICY_ALLOW = true }, {}, { boss[1], { addr = "x@attaquant.test" } }), "deux adresses affichées")

-- ------------------------------------------------------------------ provenance d'un signalement : jamais celle écrite par l'expéditeur
CONF = { addresses = { "phishing@exemple.fr" }, domains = { "exemple.fr" } }
real_dofile(ROOT .. "/mail/rspamd/spambuntu_reports.lua")
check((symbols.SPAMBUNTU_REPORT_ORIGIN.flags or ""):find("ignore_passthrough"), "provenance : sautée quand une règle a décidé")
for _, to in ipairs({ { "phishing@exemple.fr" }, { "phishing@exemple.fr", "marie@exemple.fr" }, { "marie@exemple.fr" } }) do
  local rcpts, reply = {}, nil
  for i, a in ipairs(to) do rcpts[i] = { addr = a } end
  local t = task({ from = "pdg@exemple.fr", rcpts = rcpts })
  t.set_milter_reply = function(_, r) reply = r end
  symbols.SPAMBUNTU_REPORT_ORIGIN.callback(t)
  local want = to[1]:find("phishing") and "external" or nil
  check(reply and reply.remove_headers["X-Spambuntu-Report"] == 0 and (reply.add_headers or {})["X-Spambuntu-Report"] == want, "provenance vers " .. table.concat(to, ", "))
end

-- ------------------------------------------------------------------ pièce vue par Rspamd seulement : soumise à part, une fois
do
  local function part(name, content)
    return { is_multipart = function() return false end, get_type = function() return "application", "zip" end, get_filename = function() return name end,
             is_attachment = function() return true end, get_content = function() return content end }
  end
  local t = task({})
  t.get_parts = function() return { part("a.zip", "vue"), part("fac\"ture\r\n.zip", "cachée") } end
  requests = {}
  symbols.SPAMBUNTU_FILES.callback(t)
  ANSWERS.un, ANSWER = true, { ok = true, symbols = {}, strip = {}, seen = { "sha:vue" } }
  requests[1].callback(nil, 200, "un")
  check(#requests == 2 and requests[2].body:find("filename%*=utf%-8''fac%%22ture%%0D%%0A.zip\r\n", 1) ~= nil, "seconde lecture : pièce manquante non soumise")
  requests[2].callback(nil, 200, "un")
  check(#requests == 2, "seconde lecture : elle ne doit pas se répéter")
  -- plus de pièces manquantes qu'on ne peut en soumettre : le message n'a pas été analysé en entier
  local many, found = {}, {}
  for i = 1, 14 do many[i] = part(i .. ".zip", "cachée " .. i) end
  t.get_parts, t.insert_result, requests = function() return many end, function(_, name) found[name] = true end, {}
  symbols.SPAMBUNTU_FILES.callback(t)
  requests[1].callback(nil, 200, "un")
  check(#requests == 11 and found.SPAMBUNTU_FILE_INCOMPLETE and found.SPAMBUNTU_POLICY_QUARANTINE_ATT, "seconde lecture : pièces oubliées sans le dire")
  ANSWERS, ANSWER = {}, nil
end

-- ------------------------------------------------------------------ courrier entre boîtes d'un nœud appairé : analysé ; le reste du sortant, non
for _, case in ipairs({
  { "entre boîtes", "10.0.0.5", "a@exemple.fr", { "b@exemple.fr" }, "all" },
  { "vers un autre nœud", "10.0.0.5", "a@exemple.fr", { "z@Autre.fr" }, "all" },
  { "vers une boîte et l'extérieur", "10.0.0.5", "a@exemple.fr", { "x@dehors.test", "b@exemple.fr" }, "some" },
  { "vers l'extérieur", "10.0.0.5", "a@exemple.fr", { "x@dehors.test" }, nil },
  { "au nom du domaine d'un autre nœud", "10.0.0.5", "z@autre.fr", { "b@exemple.fr" }, nil },
  { "sous-domaine", "10.0.0.5", "a@x.exemple.fr", { "b@exemple.fr" }, nil },
  { "expéditeur effacé par un utilisateur du nœud", "10.0.0.5", "", { "b@exemple.fr" }, "all" },
  { "avis ou réponse d'absence", "10.0.0.5", "", { "x@dehors.test" }, nil },
  { "expéditeur vide d'un autre serveur", "10.0.0.7", "", { "b@exemple.fr" }, nil },
  { "autre serveur du réseau de confiance", "10.0.0.7", "a@exemple.fr", { "b@exemple.fr" }, nil },
  { "Internet, au nom du domaine", "203.0.113.10", "a@exemple.fr", { "b@exemple.fr" }, nil, true },
}) do
  local name, address, from, to, want, internet = case[1], case[2], case[3], case[4], case[5], case[6]
  local t, rcpts, vars = task({}), {}, {}
  for _, r in ipairs(to) do rcpts[#rcpts + 1] = { addr = r } end
  local ip = setmetatable({ is_valid = function() return true end, is_local = function() return not internet end }, { __tostring = function() return address end })
  t.get_from_ip, t.get_recipients, t.get_from = function() return ip end, function() return rcpts end, function() return { { addr = from } } end
  t.get_mempool = function() return { get_variable = function(_, k) return vars[k] end, set_variable = function(_, k, v) vars[k] = v end } end
  check(internal.kind(t, nodes) == want, "courrier interne : " .. name .. " -> " .. tostring(internal.kind(t, nodes)))
  check(internal.to_node(t, nodes) == (name ~= "vers l'extérieur" and name ~= "avis ou réponse d'absence"), "courrier vers un nœud : " .. name)
  for _, module in ipairs({ "SPAMBUNTU_FILES", "SPAMBUNTU_URL", "SPAMBUNTU_SANDBOX" }) do
    requests = {}
    symbols[module].callback(t)
    local way = requests[1] and requests[1].headers["X-Direction"]
    if module == "SPAMBUNTU_SANDBOX" then check(way == ((want or internet) and "in" or "out"), "sandbox, " .. name .. " : " .. tostring(way))
    else check((#requests > 0) == ((want or internet) and true or false), module .. ", " .. name) end
    if module == "SPAMBUNTU_FILES" and requests[1] then
      ANSWERS.un, ANSWER = true, { ok = true, symbols = {}, strip = { string.rep("a", 64) } }
      requests[1].callback(nil, 200, "un")
      ANSWERS, ANSWER = {}, nil
      check((vars.spambuntu_strip ~= nil) == (not want), "pièce retirée d'après son type, " .. name)
    end
  end
end

-- ------------------------------------------------------------------ service des pièces jointes débordé ou arrêté
for _, case in ipairs({ { "débordé", "allow", "un", "soft reject" }, { "arrêté, livrer", "allow" }, { "arrêté, réglage absent" }, { "arrêté, quarantaine", "quarantine", nil, nil, true },
                        { "arrêté, différer", "defer", nil, "soft reject" } }) do
  CONF = { service_down = case[2] }
  real_dofile(ROOT .. "/files/rspamd/spambuntu_files.lua")
  for _, name in ipairs(case[3] and { "SPAMBUNTU_FILES" } or { "SPAMBUNTU_FILES", "SPAMBUNTU_FILES_LATE" }) do
    local t, found, pre = task({}), {}, nil
    t.insert_result = function(_, s) found[s] = true end
    t.set_pre_result = function(_, action) pre = action end
    t.cache_get = function() return "attente" end
    ANSWERS.un, ANSWER, requests = true, case[3] and { ok = true, defer = true, symbols = { { name = "SPAMBUNTU_FILE_ERROR" } } } or nil, {}
    symbols[name].callback(t)
    if requests[1] then requests[1].callback(not case[3] and "connexion refusée" or nil, 200, "un") end
    check(found.SPAMBUNTU_FILE_ERROR and pre == case[4] and (found.SPAMBUNTU_POLICY_QUARANTINE_ATT or false) == (case[5] or false), "service " .. case[1] .. " : " .. name)
  end
  ANSWERS, ANSWER = {}, nil
end

-- ------------------------------------------------------------------ moteurs lents : un budget commun garantit que les règles s'exécutent
local LIMIT = tonumber(arg[2]) - 45                                    -- part des règles, de la rétention, de la réécriture et de l'apprentissage
for _, elapsed in ipairs({ 0, 60, 120, 149, 151, 500 }) do
  for _, name in ipairs({ "SPAMBUNTU_URL", "SPAMBUNTU_SANDBOX", "SPAMBUNTU_SENDER", "SPAMBUNTU_AI" }) do
    requests = {}
    symbols[name].callback(task({ start = NOW - elapsed }))
    local wait = requests[1] and requests[1].timeout or 0
    check(wait == 0 or elapsed + wait <= LIMIT, string.format("%s : attend %s s après %s s", name, wait, elapsed))
    check(elapsed > 100 or wait > 0, name .. " : moteur ignoré sans raison")
  end
end

if #failures > 0 then io.stderr:write(table.concat(failures, "\n") .. "\n"); os.exit(1) end
print("modules : conforme")
