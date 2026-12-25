-- Spambuntu : moteur de règles de filtrage (fonctions pures, testables sans Rspamd : tests/lua/rules_lib_test.lua).
-- Doit rester équivalent à spambuntu_rules.py (facts / check / evaluate) : voir tests/data/rules_golden.json.
--
-- Vocabulaire : une « condition » est une primitive produite par spambuntu_rulefields.compile_condition ; un « fait » est
-- une donnée du message (objet, adresses, pièces jointes...). Les faits sont calculés à la demande et une seule fois :
-- une règle qui ne parle que du score ne déclenche ni lecture du texte, ni calcul sur les pièces jointes.
local M = {}

M.MAX_TEXT = 262144            -- texte examiné par message (octets)
M.MAX_MATCHES = 1000           -- occurrences comptées par motif personnalisé
local CLASS_ORDER = { "spam", "malware", "phish", "impostor", "bulk" }
M.CLASS_ORDER = CLASS_ORDER
local IS_CLASS = {}
for _, c in ipairs(CLASS_ORDER) do IS_CLASS[c] = true end

-- Moteur d'expressions régulières, fourni par le module Rspamd : fonction(motif) -> { match = f(texte), all = f(texte) } ou nil.
M.regex = nil

-- --------------------------------------------------------------------- scores

-- Score de spam 0-100 : marquage = 25, quarantaine = 50, rejet = 100 (interpolation linéaire entre les seuils).
function M.spam_score(raw, th)
  if raw <= 0 then return 0 end
  if raw >= th.reject then return 100 end
  local pts = { { 0, 0 }, { th.tag, 25 }, { th.quarantine, 50 }, { th.reject, 100 } }
  for i = 1, #pts - 1 do
    local x0, y0, x1, y1 = pts[i][1], pts[i][2], pts[i + 1][1], pts[i + 1][2]
    if raw < x1 then return math.floor(y0 + (raw - x0) / (x1 - x0) * (y1 - y0)) end
  end
  return 100
end

local function name_contains(names, text)
  for name in pairs(names) do
    if name:find(text, 1, true) then return name end
  end
  return nil
end

-- names : ensemble { NOM_DE_RÈGLE = true } ; signals : { classe = { {kind, name, points}, ... } }
function M.class_scores(names, signals, raw, th)
  local out = { spam = M.spam_score(raw, th) }
  for class, list in pairs(signals) do
    local total = 0
    for _, s in ipairs(list) do
      if s.kind == "exact" then
        if names[s.name] then total = total + s.points end
      elseif name_contains(names, s.name) then
        total = total + s.points
      end
    end
    out[class] = math.min(100, total)
  end
  return out
end

-- --------------------------------------------------------------------- texte

-- Remplace les caractères non ASCII d'après une table { caractère = remplacement }, puis réduit les espaces.
local function translate(text, map)
  if map and text:find("[\194-\244]") then text = text:gsub("[\194-\244][\128-\191]*", map) end
  text = text:gsub("[ \t\r\n\f\v]+", " ")
  return (text:gsub("^ ", ""):gsub(" $", ""))
end

function M.squeeze(text, conf) return translate(text, conf.clean) end
function M.fold(text, conf) return translate(text, conf.fold):lower() end

local function is_word_byte(b) return b ~= nil and (b >= 128 or (b >= 97 and b <= 122) or (b >= 48 and b <= 57)) end

-- Expression entière présente dans un texte replié : « rib » ne correspond pas à « distribution ».
local function has_phrase(text, phrase)
  local first, last, from = is_word_byte(phrase:byte(1)), is_word_byte(phrase:byte(-1)), 1
  while true do
    local a, b = text:find(phrase, from, true)
    if not a then return false end
    if not (first and a > 1 and is_word_byte(text:byte(a - 1))) and not (last and is_word_byte(text:byte(b + 1))) then return true end
    from = a + 1
  end
end

-- --------------------------------------------------------------------- adresses IP (sans dépendance à Rspamd)

local function parse_ip(text)
  text = tostring(text or "")
  local a, b, c, d = text:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if a then
    local bytes = { tonumber(a), tonumber(b), tonumber(c), tonumber(d) }
    for _, x in ipairs(bytes) do if x > 255 then return nil end end
    return bytes
  end
  if not text:find(":", 1, true) or not text:match("^[%x:%.]+$") then return nil end
  local head, tail = text, nil
  local at = text:find("::", 1, true)
  if at then head, tail = text:sub(1, at - 1), text:sub(at + 2) end
  local function groups(part)
    local out = {}
    for g in part:gmatch("[^:]+") do
      if g:find(".", 1, true) then
        local v4 = parse_ip(g)
        if not v4 then return nil end
        for _, x in ipairs(v4) do out[#out + 1] = x end
      else
        local n = tonumber(g, 16)
        if not n or n > 65535 then return nil end
        out[#out + 1] = math.floor(n / 256)
        out[#out + 1] = n % 256
      end
    end
    return out
  end
  if tail and (tail:find("::", 1, true) or tail:sub(1, 1) == ":") then return nil end
  local left, right = groups(head), {}
  if tail then right = groups(tail) end
  if not left or not right then return nil end
  if (not tail and #left ~= 16) or #left + #right > 16 then return nil end
  while #left + #right < 16 do left[#left + 1] = 0 end
  for _, x in ipairs(right) do left[#left + 1] = x end
  return left
end
M.parse_ip = parse_ip

local function parse_net(entry)
  local base, len = entry:match("^(.-)/(%d+)$")
  local bytes = parse_ip(base or entry)
  if not bytes then return nil end
  local bits = tonumber(len) or #bytes * 8
  if bits > #bytes * 8 then return nil end
  return { bytes = bytes, bits = bits }
end

local function in_net(net, ip)
  if #net.bytes ~= #ip then return false end
  local full = math.floor(net.bits / 8)
  for i = 1, full do if net.bytes[i] ~= ip[i] then return false end end
  local rest = net.bits % 8
  if rest == 0 then return true end
  local unit = 2 ^ (8 - rest)
  return math.floor(net.bytes[full + 1] / unit) == math.floor(ip[full + 1] / unit)
end

-- --------------------------------------------------------------------- listes et groupes

local function is_ip_entry(entry)
  return entry:find(":", 1, true) ~= nil or entry:match("^%d+%.%d+%.%d+%.%d+/?%d*$") ~= nil
end

-- Prépare une liste d'entrées (adresses, domaines, réseaux IP) pour des recherches rapides.
-- `untils` : { entrée = fin de validité (temps Unix) } ; valeur 0 : sans expiration.
function M.compile_list(entries, untils)
  local list = { exact = {}, domains = {}, nets = {}, words = {}, phrases = {} }
  for _, entry in ipairs(entries or {}) do
    local limit = untils and tonumber(untils[entry]) or 0
    if entry:find("@", 1, true) then
      list.exact[entry] = limit
    elseif is_ip_entry(entry) then
      local net = parse_net(entry)
      if net then net.limit = limit; list.nets[#list.nets + 1] = net end
    else
      list.domains[entry] = limit
    end
  end
  return list
end

-- Liste nommée rendue par spambuntu_lists.render : { kind, e = { valeur = fin de validité ou 0 } }.
function M.compile_named(def)
  local values = {}
  for value in pairs(def.e or {}) do values[#values + 1] = value end
  table.sort(values)
  if def.kind ~= "words" then
    local list = M.compile_list(values, def.e)
    list.kind = def.kind
    return list
  end
  local list = { kind = "words", exact = {}, domains = {}, nets = {}, words = {}, phrases = {} }
  for _, value in ipairs(values) do
    if value:match("^[%w\128-\255]+$") then list.words[value] = def.e[value] or 0
    else list.phrases[#list.phrases + 1] = { text = value, limit = def.e[value] or 0 } end
  end
  return list
end

local function alive(limit, now) return limit ~= nil and (limit == 0 or not now or now < limit) end

-- Domaines à comparer : le domaine de l'adresse (ou l'hôte) et ses parents, sauf l'extension seule.
local function domain_chain(value)
  local domain = value:match("@([^@]*)$") or value
  local labels = {}
  for label in (domain .. "."):gmatch("([^.]*)%.") do labels[#labels + 1] = label end
  local chain = {}
  for i = 1, #labels - 1 do chain[#chain + 1] = table.concat(labels, ".", i) end
  return chain
end

local function entry_matches(list, value, now)
  if value == "" then return false end
  if value:find("@", 1, true) and alive(list.exact[value], now) then return true end
  for _, d in ipairs(domain_chain(value)) do
    if alive(list.domains[d], now) then return true end
  end
  return false
end

local function net_matches(nets, ip, now)
  for _, net in ipairs(nets) do
    if alive(net.limit or 0, now) and in_net(net, ip) then return true end
  end
  return false
end

function M.in_list(list, addrs, ip_text, now)
  for _, addr in ipairs(addrs or {}) do
    if entry_matches(list, addr, now) then return true end
  end
  if ip_text and ip_text ~= "" and #list.nets > 0 then
    local ip = parse_ip(ip_text)
    if ip then return net_matches(list.nets, ip, now) end
  end
  return false
end

local function words_match(list, text, now)
  if next(list.words) then
    for token in text:gmatch("[a-z0-9\128-\255]+") do
      if alive(list.words[token], now) then return true end
    end
  end
  for _, phrase in ipairs(list.phrases) do
    if alive(phrase.limit, now) and has_phrase(text, phrase.text) then return true end
  end
  return false
end

-- --------------------------------------------------------------------- contenu sensible

local IBAN_LENGTH = { AD = 24, AE = 23, AL = 28, AT = 20, AZ = 28, BA = 20, BE = 16, BG = 22, BH = 22, BR = 29, BY = 28, CH = 21, CR = 22, CY = 28,
  CZ = 24, DE = 22, DK = 18, DO = 28, EE = 20, EG = 29, ES = 24, FI = 18, FO = 18, FR = 27, GB = 22, GE = 22, GI = 23, GL = 18, GR = 27, GT = 28, HR = 21,
  HU = 28, IE = 22, IL = 23, IQ = 23, IS = 26, IT = 27, JO = 30, KW = 30, KZ = 20, LB = 28, LC = 32, LI = 21, LT = 20, LU = 20, LV = 21, LY = 25, MC = 27,
  MD = 24, ME = 22, MK = 19, MR = 27, MT = 31, MU = 30, NL = 18, NO = 15, PK = 24, PL = 28, PS = 29, PT = 25, QA = 29, RO = 24, RS = 22, SA = 24, SC = 31,
  SD = 18, SE = 24, SI = 19, SK = 24, SM = 27, ST = 25, SV = 28, TN = 24, TR = 26, UA = 29, VA = 22, VG = 24, XK = 20 }

local function alnum_at(text, i)
  local b = text:byte(i)
  return b ~= nil and ((b >= 48 and b <= 57) or (b >= 65 and b <= 90) or (b >= 97 and b <= 122))
end

-- `count` caractères de la classe `class` à partir de `i`, avec au plus un séparateur (espace, tiret, point) entre deux.
local function collect(text, i, count, class)
  local out, pos, gap = {}, i, false
  while #out < count do
    local c = text:sub(pos, pos)
    if c == "" then return nil end
    if c:match(class) then
      out[#out + 1], gap = c, false
    elseif not gap and #out > 0 and (c == " " or c == "-" or c == ".") then
      gap = true
    else
      return nil
    end
    pos = pos + 1
  end
  return table.concat(out), pos
end

function M.iban_ok(value)
  local digits = (value:sub(5) .. value:sub(1, 4)):gsub("%u", function(c) return tostring(c:byte() - 55) end)
  local rest = 0
  for c in digits:gmatch("%d") do rest = (rest * 10 + tonumber(c)) % 97 end
  return rest == 1
end

function M.luhn_ok(value)
  local total, double = 0, false
  for i = #value, 1, -1 do
    local n = tonumber(value:sub(i, i))
    if double then n = n * 2; if n > 9 then n = n - 9 end end
    total, double = total + n, not double
  end
  return total % 10 == 0 and value:match("^(%d)%1*$") == nil
end

local function card_lengths(head)
  local n2, n3, n4 = tonumber(head:sub(1, 2)), tonumber(head:sub(1, 3)), tonumber(head)
  if head:sub(1, 1) == "4" then return { 19, 16, 13 } end
  if (n2 >= 51 and n2 <= 55) or (n4 >= 2221 and n4 <= 2720) then return { 16 } end
  if n2 == 34 or n2 == 37 then return { 15 } end
  if n4 == 6011 or n2 == 65 or (n3 >= 644 and n3 <= 649) or (n4 >= 3528 and n4 <= 3589) then return { 16 } end
  if n2 == 36 or n2 == 38 or (n3 >= 300 and n3 <= 305) then return { 14 } end
  return {}
end

function M.nir_ok(value)
  local month, dept, rest, key = value:match("^[12378]%d%d(%d%d)(%d[%dAB])(%d%d%d%d%d%d)(%d%d)$")
  if not month or (dept:match("%u") and dept ~= "2A" and dept ~= "2B") or rest:sub(4) == "000" then return false end
  month = tonumber(month)
  if not ((month >= 1 and month <= 12) or month == 20 or (month >= 30 and month <= 42) or month >= 50) then return false end
  local number
  if dept == "2A" then number = value:sub(1, 5) .. "19" .. rest
  elseif dept == "2B" then number = value:sub(1, 5) .. "18" .. rest
  else number = value:sub(1, 13) end
  return 97 - tonumber(number) % 97 == tonumber(key)
end

local FINDERS = {
  iban = function(text, add)
    local from = 1
    while true do
      local a = text:find("[A-Za-z][A-Za-z]%d%d", from)
      if not a then return end
      local size = IBAN_LENGTH[text:sub(a, a + 1):upper()]
      if size and not alnum_at(text, a - 1) then
        local value, stop = collect(text, a, size, "[A-Za-z0-9]")
        if value and not alnum_at(text, stop) and M.iban_ok(value:upper()) then add(value:upper()) end
      end
      from = a + 1
    end
  end,
  card = function(text, add)
    local from = 1
    while true do
      local a = text:find("[2-6]", from)
      if not a then return end
      if not alnum_at(text, a - 1) then
        local head = collect(text, a, 4, "%d")
        for _, size in ipairs(head and card_lengths(head) or {}) do
          local value, stop = collect(text, a, size, "%d")
          if value and not alnum_at(text, stop) and M.luhn_ok(value) then add(value); break end
        end
      end
      from = a + 1
    end
  end,
  nir = function(text, add)
    local from = 1
    while true do
      local a = text:find("[12378]", from)
      if not a then return end
      if not alnum_at(text, a - 1) then
        local value, stop = collect(text, a, 15, "[0-9ABab]")
        if value and not alnum_at(text, stop) and M.nir_ok(value:upper()) then add(value:upper()) end
      end
      from = a + 1
    end
  end,
}

-- Nombre de valeurs différentes trouvées pour un type de contenu sensible.
function M.count_sensitive(kind, text, pattern)
  local seen, count = {}, 0
  local function add(value)
    if not seen[value] and count < M.MAX_MATCHES then seen[value] = true; count = count + 1 end
  end
  if kind == "custom" then
    local re = pattern and pattern ~= "" and M.regex and M.regex(pattern)
    for _, value in ipairs(re and re.all(text) or {}) do add(value) end
  elseif FINDERS[kind] then
    FINDERS[kind](text, add)
  end
  return count
end

-- --------------------------------------------------------------------- faits

local function lower_all(list)
  local out = {}
  for _, v in ipairs(list or {}) do
    if v and v ~= "" then out[#out + 1] = tostring(v):lower() end
  end
  return out
end

local function aligned(a, b)
  if a == "" or b == "" then return false end
  if a == b then return true end
  return a:sub(-(#b + 1)) == "." .. b or b:sub(-(#a + 1)) == "." .. a
end

local function extension(name)
  return (name:lower():match("%.([^.%s/\\]+)%s*$") or "")
end

-- Chaque fait dérivé, calculé à partir des faits de base (fournis par le module Rspamd ou par un test).
local DERIVED = {
  scores = function(f) return M.class_scores(f.names, f.conf.signals, f.raw, f.conf.thresholds) end,
  from_addr = function(f) return lower_all({ f.mime_from }) end,
  env_addr = function(f) return lower_all({ f.env_from }) end,
  senders = function(f) return lower_all({ f.mime_from or "", f.env_from or "" }) end,
  recipients = function(f) return lower_all(f.rcpts) end,
  rcpt_count = function(f) return #f.recipients end,
  now_ts = function(f) return f.now and f.now.ts or nil end,
  dmarc_reject = function(f) return f.names.DMARC_POLICY_REJECT and true or false end,
  first_contact = function(f) return (f.names.SPAMBUNTU_FIRST_CONTACT or f.names.SPAMBUNTU_SENDER_FIRST_CONTACT) and true or false end,
  blocklist = function(f) return M.in_list(f.lists.block, f.senders, f.ip, f.now_ts) end,
  safelist = function(f)
    if M.in_list(f.lists.safe, {}, f.ip, f.now_ts) then return true end
    local from, env = (f.from_addr[1] or ""), (f.env_addr[1] or "")
    local authenticated = f.names.DMARC_POLICY_ALLOW or (f.names.R_SPF_ALLOW and aligned(from:match("@([^@]*)$") or "", env:match("@([^@]*)$") or ""))
    return authenticated and M.in_list(f.lists.safe, { from }, "", f.now_ts) or false
  end,
  att_names = function(f)
    local out = {}
    for _, a in ipairs(f.attachments or {}) do if not a.inner and a.name and a.name ~= "" then out[#out + 1] = a.name end end
    return out
  end,
  att_exts = function(f)
    local out = {}
    for _, a in ipairs(f.attachments or {}) do
      local ext = extension(a.name or "")
      if ext ~= "" then out[#out + 1] = ext end
      if a.ext and a.ext ~= "" and a.ext:lower() ~= ext then out[#out + 1] = a.ext:lower() end      -- extension d'après le contenu
    end
    return out
  end,
  att_types = function(f)
    local out = {}
    for _, a in ipairs(f.attachments or {}) do if not a.inner and a.type and a.type ~= "" then out[#out + 1] = a.type:lower() end end
    return out
  end,
  att_count = function(f)
    local n = 0
    for _, a in ipairs(f.attachments or {}) do if not a.inner then n = n + 1 end end
    return n
  end,
  att_present = function(f) return f.att_count > 0 end,
  att_max_size = function(f)
    local n = 0
    for _, a in ipairs(f.attachments or {}) do if not a.inner and (a.size or 0) > n then n = a.size end end
    return n
  end,
  ip_bytes = function(f) return parse_ip(f.ip) or false end,
  sensitive_text = function(f) return M.squeeze((f.subject or "") .. "\n" .. (f.body or ""), f.conf) end,
}
-- Faits lus sous un autre nom ou présentés comme une liste de textes.
local AS_LIST = { from_name = true, env_from = true, auth_user = true, hostname = true, helo = true, subject = true, body = true, country = true }

-- Table des faits : `base` (éventuellement paresseuse) complétée par les faits dérivés ; chaque calcul n'a lieu qu'une fois.
-- lists : { block, safe, named = { id = liste compilée }, groups = { id = liste compilée } }
function M.facts(base, conf, lists)
  local cache = { conf = conf, lists = lists, memo = {} }
  return setmetatable({}, { __index = function(self, key)
    local value = cache[key]
    if value == nil then
      local make = DERIVED[key]
      if make then value = make(self) else value = base[key] end
      if value == nil then value = false end
      cache[key] = value
    end
    if value == false then return nil end
    return value
  end })
end

-- Valeurs textuelles d'un fait, sous la forme demandée : "plain", "fold" ou "squeeze" (mises en cache).
local function values_of(facts, cond, form)
  local key, list = cond.f, nil
  if key == "headers" then
    list = facts.headers and facts.headers[cond.name] or {}
    key = "headers:" .. cond.name
  elseif key == "env_from" then
    list = facts.env_addr
  elseif AS_LIST[key] then
    local v = facts[key]
    list = (v and v ~= "") and { v } or {}
  else
    list = facts[key] or {}
  end
  if form == "plain" then return list end
  local memo, slot = facts.memo, form .. ":" .. key
  if not memo[slot] then
    local out = {}
    for i, v in ipairs(list) do out[i] = form == "fold" and M.fold(tostring(v), facts.conf) or M.squeeze(tostring(v), facts.conf) end
    memo[slot] = out
  end
  return memo[slot]
end

-- --------------------------------------------------------------------- conditions

local CHECKS = {}

function CHECKS.num(c, f)
  local v = IS_CLASS[c.f] and f.scores[c.f] or f[c.f] or 0
  if c.op == ">=" then return v >= c.v end
  if c.op == "<=" then return v <= c.v end
  return v == c.v
end

function CHECKS.bool(c, f) return (f[c.f] and true or false) == c.v end

function CHECKS.sym(c, f)
  if c.known then
    local seen = false
    for _, name in ipairs(c.known) do if f.names[name] then seen = true; break end end
    if not seen then return false end
  end
  local hit = false
  for _, name in ipairs(c.any or {}) do if f.names[name] then hit = true; break end end
  if not hit then
    for _, text in ipairs(c.has or {}) do if name_contains(f.names, text) then hit = true; break end end
  end
  return hit ~= (c.neg or false)
end

local TEXT_OPS = {
  contains = function(v, want) return v:find(want, 1, true) ~= nil end,
  equals = function(v, want) return v == want end,
  starts_with = function(v, want) return v:sub(1, #want) == want end,
  ends_with = function(v, want) return #v >= #want and v:sub(-#want) == want end,
}

function CHECKS.text(c, f)
  local hit = false
  if c.op == "exists" then
    hit = #values_of(f, c, "plain") > 0
  elseif c.op == "regex" then
    local re = M.regex and M.regex(c.v)
    if not re then return false end                    -- expression refusée par le moteur : la condition ne s'applique jamais
    for _, v in ipairs(values_of(f, c, "squeeze")) do if re.match(v) then hit = true; break end end
  elseif c.op == "in_list" then
    local list = f.lists.named[c.v]
    if not list then return false end                  -- liste supprimée : ni vrai, ni « absent de la liste »
    if list.kind == "words" then
      for _, v in ipairs(values_of(f, c, "fold")) do if words_match(list, v, f.now_ts) then hit = true; break end end
    else
      for _, v in ipairs(values_of(f, c, "plain")) do if entry_matches(list, tostring(v):lower(), f.now_ts) then hit = true; break end end
    end
  else
    local test = TEXT_OPS[c.op]
    for _, v in ipairs(values_of(f, c, "fold")) do if test(v, c.v) then hit = true; break end end
  end
  return hit ~= (c.neg or false)
end

function CHECKS.set(c, f)
  local values = values_of(f, c, "plain")
  if c.known and #values == 0 then return false end    -- pays ou langue inconnus : ni vrai, ni « différent de »
  local hit = false
  for _, v in ipairs(values) do
    for _, want in ipairs(c.v) do if v == want then hit = true; break end end
    if hit then break end
  end
  return hit ~= (c.neg or false)
end

function CHECKS.ip(c, f)
  local ip = f.ip_bytes
  if not ip then return false end
  local hit
  if c.op == "in_list" then
    local list = f.lists.named[c.v]
    if not list then return false end
    hit = net_matches(list.nets, ip, f.now_ts)
  else
    if not c.nets then
      c.nets = {}
      for _, entry in ipairs(c.v) do c.nets[#c.nets + 1] = parse_net(entry) end
    end
    hit = net_matches(c.nets, ip)
  end
  return hit ~= (c.neg or false)
end

function CHECKS.group(c, f)
  local group = f.lists.groups[c.v]
  if not group then return false end                   -- groupe supprimé ou annuaire absent : ni vrai, ni « hors du groupe »
  return M.in_list(group, f[c.f] or {}, "") ~= (c.neg or false)
end

function CHECKS.time(c, f)
  if not f.now then return false end
  local function open(day) for _, d in ipairs(c.days) do if d == day then return true end end return false end
  local day, minute, hit = f.now.day, f.now.minute, false
  if c.from == c.to then hit = open(day)
  elseif c.from < c.to then hit = open(day) and minute >= c.from and minute < c.to
  else hit = (open(day) and minute >= c.from) or (open((day + 5) % 7 + 1) and minute < c.to) end      -- plage qui passe minuit
  return hit ~= (c.neg or false)
end

-- Comptes gardés pour tout le message : 200 règles sur les IBAN ne lisent le texte qu'une fois.
local function sensitive_count(f, kind, pattern)
  local slot = "dlp:" .. kind .. ":" .. (kind == "custom" and pattern or "")
  if not f.memo[slot] then f.memo[slot] = M.count_sensitive(kind, f.sensitive_text, pattern) end
  return f.memo[slot]
end

function CHECKS.dlp(c, f)
  local total = 0
  for _, kind in ipairs(c.kinds) do
    total = total + sensitive_count(f, kind, c.re)
    if total >= c.min then break end
  end
  return (total >= c.min) ~= (c.neg or false)
end

function M.check(cond, facts)
  if cond.c then return M.check_all(cond.m, cond.c, facts) end
  local test = CHECKS[cond.t]
  return test and test(cond, facts) or false
end

function M.check_all(match, conditions, facts)
  for _, cond in ipairs(conditions) do
    local ok = M.check(cond, facts)
    if match == "any" and ok then return true end
    if match ~= "any" and not ok then return false end
  end
  return match ~= "any"
end

-- Une redirection déjà faite par cette passerelle pour ce message n'est pas refaite : la règle est ignorée.
local function applicable(rule, facts)
  return not (rule.disposition == "redirect" and facts.looped)
end

-- Retourne { matched = {règles satisfaites}, watched = {règles en observation satisfaites}, final = règle qui décide ou nil }
function M.evaluate(rules, facts)
  local out = { matched = {}, watched = {}, final = nil }
  for _, rule in ipairs(rules) do
    if applicable(rule, facts) and M.check_all(rule.match, rule.conditions, facts) then
      if rule.observe then
        out.watched[#out.watched + 1] = rule
      else
        out.matched[#out.matched + 1] = rule
        if rule.disposition ~= "continue" then out.final = rule; break end
      end
    end
  end
  return out
end

-- --------------------------------------------------------------------- explication (page « Tester les règles »)

local function shorten(value, size)
  value = M.squeeze(tostring(value), { clean = nil }):gsub("[%c]", " ")
  if #value <= size then return value end
  value = value:sub(1, size)
  return (value:gsub("[\194-\244][\128-\191]*$", "")) .. "…"
end

-- Valeur observée dans le message, pour expliquer une condition. Les contenus sensibles sont comptés, jamais recopiés.
function M.seen(c, f)
  local function join(list)
    local out = {}
    for i, v in ipairs(list) do
      if i > 4 then out[#out + 1] = "… (" .. #list .. ")"; break end
      out[#out + 1] = shorten(v, 60)
    end
    return table.concat(out, ", ")
  end
  if c.t == "num" then
    local v = IS_CLASS[c.f] and f.scores[c.f] or f[c.f] or 0
    if c.f == "size" or c.f == "att_max_size" then return string.format("%.2f Mo", v / 1048576) end
    return tostring(v == math.floor(v) and string.format("%d", v) or string.format("%.2f", v))
  elseif c.t == "bool" then return f[c.f] and "oui" or "non"
  elseif c.t == "sym" then
    local hits = {}
    for _, name in ipairs(c.any or {}) do if f.names[name] then hits[#hits + 1] = name end end
    for _, text in ipairs(c.has or {}) do local n = name_contains(f.names, text); if n then hits[#hits + 1] = n end end
    if #hits == 0 and c.known then for _, name in ipairs(c.known) do if f.names[name] then hits[#hits + 1] = name end end end
    return join(hits)
  elseif c.t == "text" and c.f == "body" then return #(f.body or "") .. " octets de texte"
  elseif c.t == "text" or c.t == "set" then return join(values_of(f, c, "plain"))
  elseif c.t == "ip" then return tostring(f.ip or "")
  elseif c.t == "group" then return join(f[c.f] or {})
  elseif c.t == "time" and f.now then
    local days = { "lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche" }
    return string.format("%s %02d:%02d", days[f.now.day], math.floor(f.now.minute / 60), f.now.minute % 60)
  elseif c.t == "dlp" then
    local out = {}
    for _, kind in ipairs(c.kinds) do out[#out + 1] = kind .. " : " .. sensitive_count(f, kind, c.re) end
    return table.concat(out, ", ")
  end
  return ""
end

local function explain(match, conditions, facts)
  local out = {}
  for _, c in ipairs(conditions) do
    if c.c then out[#out + 1] = { ok = M.check(c, facts), match = c.m, conditions = explain(c.m, c.c, facts) }
    else out[#out + 1] = { ok = M.check(c, facts), seen = M.seen(c, facts) } end
  end
  return out
end

-- Toutes les règles, y compris celles qu'une décision antérieure empêche d'examiner et celles qui sont désactivées.
-- state : "decides", "applies" (poursuivre), "watched", "no", "after" (vraie, mais une règle précédente a décidé), "off", "loop".
function M.trace(rules, off, facts)
  local out, decided = {}, false
  for _, rule in ipairs(rules) do
    local ok = M.check_all(rule.match, rule.conditions, facts)
    local state = "no"
    if ok then
      if not applicable(rule, facts) then state = "loop"
      elseif decided then state = "after"
      elseif rule.observe then state = "watched"
      elseif rule.disposition == "continue" then state = "applies"
      else state, decided = "decides", true end
    end
    out[#out + 1] = { id = rule.id, ok = ok, state = state, conditions = explain(rule.match, rule.conditions, facts) }
  end
  for _, rule in ipairs(off or {}) do
    out[#out + 1] = { id = rule.id, ok = M.check_all(rule.match, rule.conditions, facts), state = "off", conditions = explain(rule.match, rule.conditions, facts) }
  end
  return out
end

-- --------------------------------------------------------------------- effets

local ACTIONS = { deliver = "no action", redirect = "no action", tag = "add header", reject = "reject", discard = "reject", defer = "soft reject" }

-- Action Rspamd correspondant à la disposition d'une règle.
function M.rspamd_action(rule, quarantine_enabled)
  if rule.disposition == "quarantine" then return quarantine_enabled and "quarantine" or "add header" end
  return ACTIONS[rule.disposition]
end

function M.scores_text(scores, sep)
  local parts = {}
  for _, class in ipairs(CLASS_ORDER) do parts[#parts + 1] = class .. ":" .. tostring(scores[class] or 0) end
  return table.concat(parts, sep or ";")
end

local function add_unique(list, items)
  local seen = {}
  for _, v in ipairs(list) do seen[v] = true end
  for _, v in ipairs(items or {}) do if v ~= "" and not seen[v] then seen[v] = true; list[#list + 1] = v end end
end

-- Tout ce que les règles satisfaites demandent, sous une forme que le module Rspamd n'a plus qu'à appliquer.
-- { action, message, options = {SPAMBUNTU_RULE}, seen = {SPAMBUNTU_RULE_SEEN}, add = {}, remove = {}, add_rcpt = {}, del_rcpt = {},
--   discard, banner, prefix, strip = { all, exts = {} }, loop_mark }
function M.plan(result, facts, conf)
  local final = result.final
  local out = { options = {}, seen = {}, add = {}, remove = {}, add_rcpt = {}, del_rcpt = {}, strip = { all = false, exts = {} }, prefix = "" }
  -- Les en-têtes X-Spambuntu-* envoyés par l'expéditeur ne sont jamais conservés : seuls les nôtres font foi.
  out.remove["X-Spambuntu-Rule"], out.remove["X-Spambuntu-Scores"] = 0, 0
  local quarantined = final and final.disposition == "quarantine" and conf.quarantine_enabled
  local delivered = not final or final.disposition == "deliver" or final.disposition == "tag" or final.disposition == "redirect"
      or (final.disposition == "quarantine" and not conf.quarantine_enabled)
  local bcc, prefixes = {}, {}
  for _, rule in ipairs(result.matched) do
    for _, header in ipairs(rule.headers or {}) do
      out.add[header.name] = header.value
      out.remove[header.name] = 0
    end
    for _, name in ipairs(rule.remove_headers or {}) do if not out.add[name] then out.remove[name] = 0 end end
    if delivered then
      add_unique(bcc, rule.bcc)
      if rule.prefix and rule.prefix ~= "" then add_unique(prefixes, { rule.prefix }) end
      if rule.banner and rule.banner ~= "" then out.banner = rule.banner end
      if rule.strip == "all" then out.strip.all = true elseif type(rule.strip) == "table" then add_unique(out.strip.exts, rule.strip) end
    end
    if rule ~= final then out.seen[#out.seen + 1] = "with:" .. rule.id end
  end
  for _, rule in ipairs(result.watched) do out.seen[#out.seen + 1] = "watch:" .. rule.id end
  out.prefix = table.concat(prefixes, " ")
  if delivered then
    local present = {}
    for _, r in ipairs(facts.recipients) do present[r] = true end
    if final and final.disposition == "redirect" and #(final.redirect or {}) > 0 then
      local wanted = {}
      for _, r in ipairs(final.redirect) do wanted[r] = true; if not present[r] then out.add_rcpt[#out.add_rcpt + 1] = r end end
      for _, r in ipairs(facts.rcpts or {}) do if not wanted[r:lower()] then out.del_rcpt[#out.del_rcpt + 1] = r end end
      for r in pairs(wanted) do present[r] = true end
      out.loop_mark = true
    end
    if not facts.looped then
      for _, r in ipairs(bcc) do
        if not present[r] then out.add_rcpt[#out.add_rcpt + 1] = r; present[r] = true; out.loop_mark = true end
      end
    end
  end
  if final then
    out.action = M.rspamd_action(final, conf.quarantine_enabled)
    out.discard = final.disposition == "discard"
    out.message = (final.message and final.message ~= "") and final.message or nil
    if final.explain and not out.discard then
      out.add["X-Spambuntu-Rule"] = final.id
      out.add["X-Spambuntu-Scores"] = M.scores_text(facts.scores, " ")
    end
    -- Options nommées : Rspamd retire les options identiques, leur position ne veut donc rien dire.
    out.options[1] = final.id
    if quarantined then
      out.options[#out.options + 1] = "folder:" .. (final.folder or "")
      out.options[#out.options + 1] = "access:" .. (final.access or "admin")
    end
    if out.discard or final.disposition == "redirect" then out.options[#out.options + 1] = "do:" .. final.disposition end
    if facts.outbound then out.options[#out.options + 1] = "dir:out" end
    for _, class in ipairs(CLASS_ORDER) do out.options[#out.options + 1] = class .. ":" .. tostring(facts.scores[class] or 0) end
  end
  return out
end

return M
