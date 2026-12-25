-- Temps pris par Rspamd lui-même sur les textes hostiles d'une expression (lancé par spambuntu_regexcost.py : rspamadm lua regexcost.lua).
-- Écrit « rapide » si aucun texte ne dépasse la limite ; l'appelant arrête le programme s'il ne finit pas.
local regexp, ucl = require "rspamd_regexp", require "ucl"
local parser = ucl.parser()
if not parser:parse_file(os.getenv("SPAMBUNTU_TEXTES")) then return end
local job = parser:get_object()
local re = regexp.create("/" .. job.pattern:gsub("/", "\\/") .. "/iu")          -- comme spambuntu_rules.lua
if not re then return end
for _, text in ipairs(job.texts) do
  local started = os.clock()
  re:match(text)
  if os.clock() - started > job.limit then return end
end
print("rapide")
