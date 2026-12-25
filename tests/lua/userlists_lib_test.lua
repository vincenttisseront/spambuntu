-- Listes personnelles : fonctions pures (lua5.1 tests/lua/userlists_lib_test.lua CHEMIN/userlists_lib.lua).
local lib = dofile(arg[1])
local failures, count = 0, 0
local function check(name, got, want)
  count = count + 1
  if got ~= want then failures = failures + 1; print(string.format("ÉCHEC %s : %s au lieu de %s", name, tostring(got), tostring(want))) end
end

local lists, n = lib.parse("# commentaire\nmarie@exemple.fr\ts\tami@part.fr\nmarie@exemple.fr\tb\tpub.test\nmarie@exemple.fr\ts\tchef@pub.test\r\npaul@exemple.fr\tb\tx@y.fr\nabîmé\nz\tq\tw\n")
check("entrées lues", n, 4)
local mine = lists["marie@exemple.fr"]
check("domaine bloqué", lib.decide(mine, "Promo@Pub.test", "", true), "block")
check("sous-domaine bloqué", lib.decide(mine, "a@mail.pub.test", "", false), "block")
check("domaine voisin non bloqué", lib.decide(mine, "a@autrepub.test", "", false), nil)
check("bloqué par l'enveloppe", lib.decide(mine, "a@z.fr", "retour@pub.test", false), "block")
check("adresse sûre authentifiée", lib.decide(mine, "ami@part.fr", "ami@part.fr", true), "safe")
check("adresse sûre usurpée", lib.decide(mine, "ami@part.fr", "ami@part.fr", false), nil)
check("autre adresse du domaine", lib.decide(mine, "x@part.fr", "", true), nil)
check("adresse précise sûre dans un domaine bloqué", lib.decide(mine, "chef@pub.test", "chef@pub.test", true), "safe")
check("la même, usurpée", lib.decide(mine, "chef@pub.test", "chef@pub.test", false), "block")
check("enveloppe seule sûre", lib.decide(mine, "x@y.fr", "ami@part.fr", true), nil)
check("sans liste", lib.decide(nil, "x@y.fr", "", true), nil)
check("sans expéditeur", lib.decide(mine, "", "", true), nil)
local function has(set) return function(name) return set[name] or false end end
check("DMARC", lib.authenticated("a@b.fr", "z@autre.fr", has({ DMARC_POLICY_ALLOW = true })), true)
check("SPF aligné", lib.authenticated("a@b.fr", "z@mail.b.fr", has({ R_SPF_ALLOW = true })), true)
check("SPF non aligné", lib.authenticated("a@b.fr", "z@ab.fr", has({ R_SPF_ALLOW = true })), false)
check("rien", lib.authenticated("a@b.fr", "a@b.fr", has({})), false)
check("fichier vide", select(2, lib.parse("")), 0)
if failures > 0 then os.exit(1) end
print(count .. " vérifications réussies")
