-- Tests de auth_lib.lua : exécutés par tests/test_auth.py (lua5.1, luajit ou « rspamadm lua -s »).
local lib = dofile(os.getenv("AUTH_LIB"))
local failures = {}
local function eq(got, want, what)
  if got ~= want then failures[#failures + 1] = string.format("%s : obtenu %s, attendu %s", what, tostring(got), tostring(want)) end
end
local function tld(d) return d:match("([^.]+%.[^.]+)$") or d end
local function set(list) local s = {}; for _, v in ipairs(list) do s[v] = true end; return s end

-- Texte d'une décision : « -SYMBOLE » retiré, « SYMBOLE » inséré, « ?motif » différé.
local function run(input, conf)
  local base = { names = set(input.names or {}), from_domains = input.from or { "expediteur.test" }, env_domain = input.env or "expediteur.test",
                 dkim = input.dkim, arc = input.arc, tld = tld, in_networks = function(n) return n[1] == input.net end }
  local r = lib.decide(base, conf)
  local out = {}
  for _, s in ipairs(r.remove) do out[#out + 1] = "-" .. s end
  for _, i in ipairs(r.insert) do out[#out + 1] = i[1]:gsub("SPAMBUNTU_", "") .. (i[2] ~= 0 and ("=" .. i[2]) or "") end
  for _, d in ipairs(r.defer) do out[#out + 1] = "?" .. d end
  return table.concat(out, " "), r
end
local function policy(symbol, action) return { policies = { { symbol = symbol, action = action, label = "X" } }, dmarc_pass_wins = true } end

-- domaines
eq(lib.in_domain("a.exemple.fr", "exemple.fr"), true, "sous-domaine")
eq(lib.in_domain("faux-exemple.fr", "exemple.fr"), false, "suffixe trompeur")
eq(lib.in_domain("exemple.fr.pirate.test", "exemple.fr"), false, "préfixe trompeur")
eq(lib.in_domain("", "exemple.fr"), false, "domaine vide")
eq(lib.clean("a;b,c{d}[e]\n(f)"):find("[;,{}%[%]\n()]"), nil, "option sans séparateur")

-- politique par résultat
eq(run({ names = { "R_SPF_FAIL" } }, policy("R_SPF_FAIL", "reject")), "POLICY_REJECT_AUTH", "SPF fail rejeté")
eq(run({ names = { "R_SPF_FAIL", "DMARC_POLICY_ALLOW" } }, policy("R_SPF_FAIL", "reject")), "", "DMARC conforme l'emporte")
eq(run({ names = { "R_DKIM_REJECT", "R_DKIM_ALLOW" } }, policy("R_DKIM_REJECT", "quarantine")), "", "une autre signature est valide")
eq(run({ names = { "R_DKIM_REJECT" } }, policy("R_DKIM_REJECT", "quarantine")), "POLICY_QUARANTINE_AUTH", "signature fausse")
eq(run({ names = { "DMARC_POLICY_SOFTFAIL" } }, policy("DMARC_POLICY_SOFTFAIL", "tag")), "POLICY_TAG_AUTH", "DMARC p=none marqué")
eq(run({ names = { "R_SPF_DNSFAIL" } }, policy("R_SPF_DNSFAIL", "defer")), "?X expediteur.test", "différé")
eq(run({ names = { "R_SPF_NA", "R_DKIM_NA", "DMARC_NA", "ARC_NA" } }, policy("AUTH_NA", "tag")), "POLICY_TAG_AUTH", "rien du tout")
eq(run({ names = { "R_SPF_NA", "R_DKIM_NA", "DMARC_NA" } }, policy("AUTH_NA", "tag")), "", "une chaîne ARC existe")
eq(run({ names = { "R_SPF_FAIL" } }, {}), "", "configuration vide")

-- exceptions
local exempt = { exceptions = { { domain = "expediteur.test", ignore = { spf = true, dmarc = true }, networks = {} } },
                 policies = { { symbol = "R_SPF_FAIL", action = "reject", label = "X" } } }
eq(run({ names = { "R_SPF_FAIL", "DMARC_POLICY_REJECT", "R_DKIM_NA" } }, exempt), "-R_SPF_FAIL -DMARC_POLICY_REJECT AUTH_EXEMPT AUTH_EXEMPT", "exception SPF et DMARC")
eq(run({ names = { "R_SPF_FAIL" }, env = "autre.test" }, exempt), "POLICY_REJECT_AUTH", "SPF se juge sur l'enveloppe")
exempt.exceptions[1].networks = { "partenaire" }
eq(run({ names = { "R_SPF_FAIL" }, net = "partenaire" }, exempt), "-R_SPF_FAIL AUTH_EXEMPT", "exception depuis la bonne adresse")
eq(run({ names = { "R_SPF_FAIL" }, net = "ailleurs" }, exempt), "POLICY_REJECT_AUTH", "exception refusée ailleurs")

-- usurpation d'un domaine protégé
local own = { domains = { "exemple.fr" }, own_spoof = { action = "quarantine", points = 3 } }
local boss = { "exemple.fr" }
eq(run({ from = boss, names = { "R_SPF_NA" } }, own), "AUTH_OWN_SPOOF POLICY_QUARANTINE_AUTH", "usurpation")
eq(run({ from = { "paie.exemple.fr" }, names = {} }, own), "AUTH_OWN_SPOOF POLICY_QUARANTINE_AUTH", "sous-domaine usurpé")
eq(run({ from = { "autre.test", "exemple.fr" }, names = {} }, own), "AUTH_OWN_SPOOF POLICY_QUARANTINE_AUTH", "second From")
eq(run({ from = boss, env = "mail.exemple.fr", names = { "R_SPF_ALLOW" } }, own), "", "SPF aligné")
eq(run({ from = boss, env = "pirate.test", names = { "R_SPF_ALLOW" } }, own), "AUTH_OWN_SPOOF POLICY_QUARANTINE_AUTH", "SPF valide mais non aligné")
eq(run({ from = boss, names = {}, dkim = { { domain = "exemple.fr", result = "+" } } }, own), "", "DKIM aligné")
eq(run({ from = boss, names = {}, dkim = { { domain = "pirate.test", result = "+" }, { domain = "exemple.fr", result = "-" } } }, own), "AUTH_OWN_SPOOF POLICY_QUARANTINE_AUTH", "DKIM d'un autre domaine")
eq(run({ from = boss, env = "exemple.fr", names = { "R_SPF_DNSFAIL" } }, own), "AUTH_OWN_SPOOF", "panne DNS : aucune action")
own.own_spoof.action = "score"
eq(run({ from = boss, names = {} }, own), "AUTH_OWN_SPOOF=3", "points")
own.own_spoof.action = "observe"
eq(run({ from = boss, names = {} }, own), "AUTH_OWN_SPOOF", "observation")

-- exigences
local need = { requirements = { { domain = "banque.test", need = "any", action = "reject" }, { domain = "carte.banque.test", need = "dkim", action = "tag" } } }
eq(run({ from = { "banque.test" }, names = {} }, need), "AUTH_REQUIRED POLICY_REJECT_AUTH", "exigence")
eq(run({ from = { "banque.test" }, env = "banque.test", names = { "R_SPF_ALLOW" } }, need), "", "exigence satisfaite")
eq(run({ from = { "carte.banque.test" }, env = "banque.test", names = { "R_SPF_ALLOW" } }, need), "AUTH_REQUIRED POLICY_TAG_AUTH", "entrée la plus précise")
need.exceptions = { { domain = "banque.test", ignore = { spoof = true }, networks = { "routeur" } } }
eq(run({ from = { "banque.test" }, names = {}, net = "routeur" }, need), "AUTH_EXEMPT", "exigence levée pour un prestataire")

-- ARC
local trusted = { arc_trusted = { "liste.test", "google.com" } }
local function chain(seals, results) return { valid = true, seals = seals, results = results } end
local pass = { i = "1", dmarc = "pass", from = "expediteur.test" }
local failed = { "DMARC_POLICY_REJECT", "ARC_ALLOW" }
eq(run({ names = failed, arc = chain({ { i = 1, d = "liste.test" } }, { pass }) }, trusted), "-DMARC_POLICY_REJECT ARC_TRUSTED", "transitaire de confiance")
eq(run({ names = failed, arc = chain({ { i = 1, d = "inconnu.test" } }, { pass }) }, trusted), "", "transitaire inconnu")
eq(run({ names = failed, arc = chain({ { i = 1, d = "liste.test" }, { i = 2, d = "pirate.test" } }, { pass }) }, trusted), "", "maillon inconnu après le maillon connu")
eq(run({ names = failed, arc = chain({ { i = 1, d = "inconnu.test" }, { i = 2, d = "liste.test" } }, { pass, { i = 2, dmarc = "fail", from = "expediteur.test" } }) }, trusted), "", "échec déjà constaté par le transitaire")
eq(run({ names = failed, arc = chain({ { i = 1, d = "liste.test" }, { i = 2, d = "google.com" } }, { pass, { i = 2, dmarc = "fail", from = "expediteur.test" } }) }, trusted), "-DMARC_POLICY_REJECT ARC_TRUSTED", "deux transitaires de confiance")
eq(run({ names = failed, arc = chain({ { i = 1, d = "liste.test" } }, { { i = 1, dmarc = "pass", from = "pirate.test" } }) }, trusted), "", "autre domaine vérifié")
eq(run({ names = failed, arc = chain({ { i = 1, d = "liste.test" } }, { { i = 1, dmarc = "pass" } }) }, trusted), "", "domaine vérifié absent")
eq(run({ names = failed, arc = chain({ { i = 1, d = "liste.test" } }, { pass, pass }) }, trusted), "", "résultats en double")
eq(run({ names = failed, arc = chain({ { i = 2, d = "liste.test" } }, { pass }) }, trusted), "", "maillon manquant")
eq(run({ names = failed, arc = { seals = { { i = 1, d = "liste.test" } }, results = { pass } } }, trusted), "", "chaîne non valide")
eq(run({ names = failed, arc = chain({ { i = 1, d = "liste.test" } }, { pass }) }, {}), "", "aucun transitaire déclaré")

-- trop de motifs : bornés
local many = { policies = {} }
for i = 1, 20 do many.policies[i] = { symbol = "S" .. i, action = "tag", label = "S" .. i } end
local names = {}
for i = 1, 20 do names[i] = "S" .. i end
local _, r = run({ names = names }, many)
eq(#r.insert, 6, "nombre de motifs borné")

if #failures > 0 then
  for _, f in ipairs(failures) do print("ECHEC " .. f) end
else
  print("TOUT EST BON")
end
