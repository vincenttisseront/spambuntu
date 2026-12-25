-- Tests de rules_lib.lua, sur les cas de tests/data/rules_golden.json (mêmes attentes que le moteur Python).
-- Deux façons de les lancer (tests/test_rules.py) :
--   rspamadm lua -s rules_lib_test.lua      dans Rspamd, avec ses expressions régulières (variable RULES_GOLDEN : le JSON) ;
--   lua5.1 / luajit rules_lib_test.lua      sans Rspamd (variable RULES_TABLE : le même contenu écrit en Lua), sauf les expressions régulières.
local lib = dofile(os.getenv("RULES_LIB"))
local failures, count = {}, 0
local function eq(got, want, what)
  count = count + 1
  if got ~= want then failures[#failures + 1] = string.format("%s : obtenu %s, attendu %s", what, tostring(got), tostring(want)) end
end

local golden
if os.getenv("RULES_TABLE") then
  golden = dofile(os.getenv("RULES_TABLE"))
else
  local parser = require("ucl").parser()
  assert(parser:parse_file(os.getenv("RULES_GOLDEN")))
  golden = parser:get_object()
  local regexp = require "rspamd_regexp"
  lib.regex = function(pattern)
    local re = regexp.create("/" .. pattern:gsub("/", "\\/") .. "/iu")
    return re and { match = function(t) return re:match(t) and true or false end, all = function(t) return re:search(t) or {} end }
  end
end
local conf = { signals = golden.signals, thresholds = golden.thresholds, fold = golden.fold, clean = golden.clean }

local function join(t) local out = {} for _, v in ipairs(t) do out[#out + 1] = v end return table.concat(out, ",") end
local function ids(list) local out = {} for _, rule in ipairs(list) do out[#out + 1] = rule.id end return join(out) end

local groups, lists = {}, {}
for id, members in pairs(golden.groups) do groups[id] = lib.compile_list(members) end
for name, def in pairs(golden.lists) do
  local r = def.rendered
  lists[name] = { block = lib.compile_list(r.lists.block, r.lists_until.block), safe = lib.compile_list(r.lists.safe, r.lists_until.safe), named = {}, groups = groups }
  for id, n in pairs(r.named) do lists[name].named[id] = lib.compile_named(n) end
end

local function facts_of(raw, change, which)
  local base = {}
  for k, v in pairs(raw) do base[k] = v end
  for k, v in pairs(change or {}) do base[k] = v end
  base.names = {}
  for _, s in ipairs(base.symbols) do base.names[s] = true end
  return lib.facts(base, conf, lists[which])
end

for _, case in ipairs(golden.cases) do
  local facts, exp = facts_of(case.facts, nil, case.lists), case.expected
  local rules = golden.sets[case.set].compiled
  local res = lib.evaluate(rules, facts)
  for class, want in pairs(exp.scores) do eq(facts.scores[class], want, case.name .. " : score " .. class) end
  eq(facts.blocklist or false, exp.blocklist, case.name .. " : liste de blocage")
  eq(facts.safelist or false, exp.safelist, case.name .. " : liste sûre")
  eq(res.final and res.final.id or "", exp.final, case.name .. " : règle finale")
  eq(ids(res.matched), join(exp.matched), case.name .. " : règles satisfaites")
  eq(ids(res.watched), join(exp.watched), case.name .. " : règles en observation")
  -- L'explication de la page « Tester les règles » désigne la même règle.
  local decided = ""
  for _, t in ipairs(lib.trace(rules, {}, facts)) do if t.state == "decides" then decided = t.id end end
  eq(decided, exp.final, case.name .. " : règle désignée par l'explication")
end

for _, case in ipairs(golden.conditions) do
  if lib.regex or not case.regex then
    local facts = facts_of(golden.message, case.change, "full")
    eq(lib.check(case.compiled, facts), case.expected, case.name)
    eq(type(lib.seen(case.compiled, facts)), "string", case.name .. " : valeur observée")
  end
end

-- interpolation du score de spam
local th = { tag = 5, quarantine = 8, reject = 15 }
for _, c in ipairs({ { 0, 0 }, { -3, 0 }, { 4.99, 24 }, { 5, 25 }, { 7.99, 49 }, { 8, 50 }, { 14.99, 99 }, { 15, 100 }, { 80, 100 } }) do
  eq(lib.spam_score(c[1], th), c[2], "spam " .. c[1])
end

-- action Rspamd
for _, c in ipairs({ { "deliver", "no action" }, { "tag", "add header" }, { "reject", "reject" }, { "quarantine", "quarantine" }, { "redirect", "no action" },
                     { "defer", "soft reject" }, { "discard", "reject" } }) do
  eq(lib.rspamd_action({ disposition = c[1] }, true), c[2], c[1])
end
eq(lib.rspamd_action({ disposition = "quarantine" }, false), "add header", "quarantaine désactivée : marquage")
eq(lib.rspamd_action({ disposition = "continue" }, true), nil, "continuer")

-- listes : entrées mal formées ignorées sans erreur
local list = lib.compile_list({ "a@b.fr", "b.fr", "not an ip/99x", "203.0.113.0/24", "1.2.3.4/33", "::1/200" })
eq(lib.in_list(list, { "x@sub.b.fr" }, ""), true, "sous-domaine")
eq(lib.in_list(list, { "x@autre.fr" }, "203.0.114.1"), false, "hors liste")
eq(lib.in_list(list, {}, "203.0.113.200"), true, "réseau")
eq(lib.in_list(list, {}, "garbage"), false, "IP illisible")
eq(lib.in_list(list, { "x@fr", "", "@", "a@" }, ""), false, "adresses mal formées")
for _, bad in ipairs({ "1.2.3", "1.2.3.256", ":::", "1::2::3", "g::1", "1:2:3:4:5:6:7:8:9", "", "::ffff:1.2.3.999" }) do eq(lib.parse_ip(bad), nil, "IP refusée " .. bad) end
eq(#lib.parse_ip("::ffff:1.2.3.4"), 16, "IPv4 dans IPv6")

-- effets : chacun n'est demandé que si le message est livré
local function plan(rules, change, options)
  local facts = facts_of(golden.message, change, "empty")
  local c = { quarantine_enabled = true }
  for k, v in pairs(options or {}) do c[k] = v end
  return lib.plan(lib.evaluate(rules, facts), facts, c)
end
local always = { { t = "num", f = "raw", op = ">=", v = -100 } }
local function rule(id, disposition, more)
  local r = { id = id, match = "all", conditions = always, disposition = disposition, headers = {}, explain = true, folder = "f", access = "admin" }
  for k, v in pairs(more or {}) do r[k] = v end
  return r
end
local extra = rule("a_plus", "continue", { bcc = { "copie@exemple.fr", "marie@exemple.fr" }, prefix = "[EXTERNE]", banner = "ext", strip = { "exe" },
                                           headers = { { name = "X-A", value = "1" } }, remove_headers = { "X-Mailer", "X-A" } })
local p = plan({ extra, rule("b_fin", "tag", { prefix = "[FACTURE]", strip = { "js" } }) })
eq(p.action, "add header", "action finale")
eq(join(p.options), "b_fin,spam:37,malware:40,phish:0,impostor:90,bulk:0", "options nommées sans quarantaine")
eq(join(p.seen), "with:a_plus", "règles poursuivre")
eq(join(p.add_rcpt), "copie@exemple.fr", "copie : pas de doublon avec un destinataire")
eq(p.prefix, "[EXTERNE] [FACTURE]", "préfixes cumulés")
eq(p.banner, "ext", "bannière")
eq(join(p.strip.exts), "exe,js", "pièces à retirer")
eq(p.add["X-A"], "1", "en-tête ajouté")
eq(p.remove["X-Mailer"], 0, "en-tête retiré")
eq(p.loop_mark, true, "marque de boucle avec une copie")
for _, d in ipairs({ "quarantine", "reject", "defer", "discard" }) do
  p = plan({ extra, rule("b_fin", d) })
  eq(#p.add_rcpt, 0, d .. " : pas de copie")
  eq(p.banner, nil, d .. " : pas de bannière")
  eq(p.prefix, "", d .. " : pas de préfixe")
end
p = plan({ rule("q", "quarantine", { folder = "admin", access = "admin" }) })
eq(join(p.options):match("^q,folder:admin,access:admin,") ~= nil, true, "dossier nommé comme l'accès : les deux options restent distinctes")
eq(plan({ rule("q", "quarantine") }, nil, { quarantine_enabled = false }).action, "add header", "quarantaine désactivée")
p = plan({ rule("r", "redirect", { redirect = { "secu@exemple.fr", "compta@exemple.fr" } }) })
eq(join(p.add_rcpt), "secu@exemple.fr", "redirection : ajout")
eq(join(p.del_rcpt), "Marie@exemple.fr", "redirection : retrait (casse d'origine)")
eq(p.loop_mark, true, "marque de boucle")
p = plan({ rule("r", "redirect", { redirect = { "secu@exemple.fr" } }), rule("s", "deliver", { bcc = { "copie@exemple.fr" } }) }, { looped = true })
eq(p.options[1], "s", "redirection déjà faite : règle suivante")
eq(#p.add_rcpt, 0, "message déjà copié : pas de nouvelle copie")
p = plan({ rule("d", "discard", { message = "x" }) })
eq(p.discard, true, "suppression")
eq(join(p.options):match("do:discard") ~= nil, true, "suppression visible dans le journal")
p = plan({ rule("w", "reject", { observe = true }) })
eq(#p.options + #p.add_rcpt, 0, "observation : aucun effet")
eq(join(p.seen), "watch:w", "observation comptée")
eq(p.action, nil, "observation : aucune action")
eq(plan({ rule("m", "reject", { message = "Refus" }) }).message, "Refus", "message personnalisé")

-- charge : 200 règles sur un message de 256 Ko
local big = { body = ("lorem ipsum dolor sit amet 12 34 é "):rep(7000) }
local many = {}
for i = 1, 200 do
  many[i] = { id = "r" .. i, match = "all", disposition = "continue", headers = {}, conditions = {
    { t = "text", f = "body", op = "contains", v = "absent" .. i, neg = true }, { t = "text", f = "subject", op = "contains", v = "facture" },
    { t = "dlp", kinds = { "iban", "card", "nir" }, min = 1, re = "", neg = i % 50 == 0 } } }
end
local start = os.clock()
lib.evaluate(many, facts_of(golden.message, big, "empty"))
local spent = os.clock() - start

if #failures > 0 then
  print(table.concat(failures, "\n"))
  os.exit(1)
end
print(string.format("OK %d contrôles, 200 règles sur 256 Ko : %.0f ms", count, spent * 1000))
