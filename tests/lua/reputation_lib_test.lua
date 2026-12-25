-- lua5.1 tests/lua/reputation_lib_test.lua appliance/reputation/rspamd/reputation_lib.lua
local lib = dofile(arg[1])
local function eq(got, want, what)
  if got ~= want then error(string.format("%s : attendu %s, obtenu %s", what, tostring(want), tostring(got)), 2) end
end
local names = { ["passerelle.exemple.fr"] = true, ["exemple.fr"] = true }
for helo, want in pairs({
  ["mail.expediteur.test"] = "nil", ["mail.expediteur.test."] = "nil", ["my_pc.corp.test"] = "nil", ["Exemple.FR"] = "self", ["passerelle.exemple.fr."] = "self",
  ["sous.exemple.fr"] = "nil", ["[203.0.113.1]"] = "literal", ["203.0.113.1"] = "literal", ["[IPv6:2001:db8::1]"] = "literal", ["2001:db8::1"] = "literal",
  ["PC-DE-LUC"] = "invalid", ["a..b"] = "invalid", [".a.b"] = "invalid", ["-x.test"] = "invalid", ["é.test"] = "invalid", ["a b.test"] = "invalid", [""] = "missing",
}) do eq(tostring(lib.helo_kind(helo, names)), want, "HELO « " .. helo .. " »") end
eq(lib.helo_kind(nil, names), "missing", "HELO nil")
eq(lib.helo_kind(string.rep("a.", 200) .. "test"), "invalid", "HELO trop long")

local slot, share = lib.window(7200 + 900)
eq(slot, 2, "tranche"); eq(share, 0.75, "part restante")

local tiers = { { days = 30, points = 2 }, { days = 7, points = 4 } }
eq(lib.tier(3, tiers).points, 4, "palier court"); eq(lib.tier(7, tiers).points, 2, "borne exclue"); eq(lib.tier(30, tiers), nil, "ancien"); eq(lib.tier(1, nil), nil, "sans palier")

local rules = { { value = "RU", mode = "score" }, { value = "64500", mode = "tag" } }
eq(lib.match_rule(rules, "ru").mode, "score", "pays"); eq(lib.match_rule(rules, 64500).mode, "tag", "AS"); eq(lib.match_rule(rules, ""), nil, "inconnu"); eq(lib.match_rule(nil, "FR"), nil, "sans règle")

eq(lib.clean("a[b];c\r\nd e(f){g}"), "a_b_c_d_e_f_g_", "option sûre"); eq(#lib.clean(string.rep("x", 500)), 80, "option bornée")

local set = { ["partenaire.fr"] = true, ["lettre@ami.test"] = true }
for address, want in pairs({ ["a@partenaire.fr"] = true, ["a@mx.partenaire.fr"] = true, ["mx.partenaire.fr"] = true, ["lettre@ami.test"] = true, ["autre@ami.test"] = false, ["a@faux-partenaire.fr"] = false, [""] = false }) do
  eq(lib.listed(address, set), want, "exemption « " .. address .. " »")
end
print("ok")
