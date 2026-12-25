-- Spambuntu : politique d'authentification (SPF, DKIM, DMARC, ARC). Chargé par Rspamd (rspamd.local.lua) ; la
-- configuration est écrite par la section « auth » dans spambuntu-auth.json.
--
-- Ce module passe après les contrôles SPF, DKIM, DMARC et ARC de Rspamd, et avant les composites et les règles. Il ne
-- décide pas : il insère SPAMBUNTU_POLICY_<ACTION>_AUTH, que le moteur de règles applique. Seule exception, le refus
-- temporaire (« différer ») d'un message dont l'authentification n'a pas pu être vérifiée : aucune règle ne sait
-- l'exprimer. Il est borné dans le temps ; ensuite le message suit son chemin normal.
local ucl = require "ucl"
local lua_redis = require "lua_redis"
local lua_util = require "lua_util"
local hash = require "rspamd_cryptobox_hash"
local rspamd_ip = require "rspamd_ip"
local rspamd_logger = require "rspamd_logger"
local rspamd_util = require "rspamd_util"

local LIB_PATH = "/etc/rspamd/spambuntu/auth_lib.lua"
local CONF_PATH = "/etc/rspamd/local.d/spambuntu-auth.json"
local DEFER_MESSAGE = "Sender authentication could not be verified, please try again later"
local DEFER_PREFIX = "spambuntu_auth_defer:"

local ok, lib = pcall(dofile, LIB_PATH)
if not ok or type(lib) ~= "table" then
  rspamd_logger.errx(rspamd_config, "spambuntu_auth : bibliothèque illisible (%s), politique désactivée", LIB_PATH)
  return
end
local parser = ucl.parser()
if not parser:parse_file(CONF_PATH) then
  rspamd_logger.errx(rspamd_config, "spambuntu_auth : configuration illisible (%s), politique désactivée", CONF_PATH)
  return
end
local conf = parser:get_object()
if type(conf) ~= "table" then return end

-- Réseaux des exceptions, préparés une fois : { {ip, version, mask} }.
for _, entry in ipairs(conf.exceptions or {}) do
  local ignore, nets = {}, {}
  for _, what in ipairs(entry.ignore or {}) do ignore[what] = true end
  for _, text in ipairs(entry.networks or {}) do
    local base, len = text:match("^(.-)/(%d+)$")
    local ip = rspamd_ip.from_string(base or text)
    if ip and ip:is_valid() then
      local mask = tonumber(len) or (ip:get_version() == 4 and 32 or 128)
      nets[#nets + 1] = { net = tostring(ip:apply_mask(mask)), version = ip:get_version(), mask = mask }
    end
  end
  entry.ignore = ignore
  -- Des réseaux demandés mais tous illisibles ne doivent pas élargir l'exception à tout internet.
  entry.networks = (#nets > 0 or #(entry.networks or {}) == 0) and nets or { { net = "aucun", version = 0, mask = 0 } }
end

local redis_params = lua_redis.parse_redis_server("spambuntu_auth")

local function is_internal(task)
  if task:get_user() then return true end
  local ip = task:get_from_ip()
  return ip and ip:is_valid() and ip:is_local()
end

local function arc_chain(task, names)
  local seals, sets = task:cache_get("arc-seals"), task:cache_get("arc-authres")
  if not names.ARC_ALLOW or type(seals) ~= "table" then return nil end
  local results = {}
  for _, set in ipairs(type(sets) == "table" and sets or {}) do
    local result = { i = set.i }
    for _, element in ipairs(set.ar or {}) do
      if element.dmarc and not result.dmarc then result.dmarc, result.from = element.dmarc, element["header.from"] end
    end
    results[#results + 1] = result
  end
  return { valid = true, seals = seals, results = results }
end

local function read_task(task)
  local names, dkim = {}, {}
  for _, sym in ipairs(task:get_symbols_all() or {}) do
    names[sym.name] = true
    if sym.name == "DKIM_TRACE" then
      for _, opt in ipairs(sym.options or {}) do
        dkim[#dkim + 1] = { domain = tostring(opt):sub(1, -3):lower(), result = tostring(opt):sub(-1) }
      end
    end
  end
  local from_domains, seen = {}, {}
  for _, from in ipairs(task:get_from("mime") or {}) do
    local domain = tostring(from.domain or ""):lower()
    if domain ~= "" and not seen[domain] and #from_domains < 10 then
      seen[domain] = true
      from_domains[#from_domains + 1] = domain
    end
  end
  local env = ((task:get_from("smtp") or {})[1] or {}).domain
  if not env or env == "" then env = task:get_helo() or "" end
  local ip = task:get_from_ip()
  return {
    names = names, dkim = dkim, from_domains = from_domains, env_domain = tostring(env):lower(), arc = arc_chain(task, names),
    tld = function(domain) return rspamd_util.get_tld(domain) end,
    in_networks = function(networks)
      if not ip or not ip:is_valid() then return false end
      for _, n in ipairs(networks) do
        if n.version == ip:get_version() and tostring(ip:apply_mask(n.mask)) == n.net then return true end
      end
      return false
    end,
  }
end

-- Refus temporaire, au plus `defer_hours` après la première tentative du même message (compteur dans Redis). Sans Redis,
-- le message n'est pas différé : mieux vaut le livrer que le faire attendre sans limite.
local function defer(task, reasons)
  if not redis_params or #reasons == 0 then return end
  local rcpt = ((task:get_recipients("smtp") or {})[1] or {}).addr or ""
  local sender = ((task:get_from("smtp") or {})[1] or {}).addr or ""
  local key = DEFER_PREFIX .. hash.create(table.concat({ sender, rcpt, task:get_message_id() or "" }, "\n")):hex():sub(1, 40)
  local limit, now = (tonumber(conf.defer_hours) or 4) * 3600, math.floor(rspamd_util.get_time())
  lua_redis.redis_make_request(task, redis_params, key, false, function(err, data)
    if err then return end
    local first = tonumber(data)
    if first and now - first >= limit then
      task:insert_result("SPAMBUNTU_AUTH_DEFER", 0.0, "delai depasse " .. reasons[1])
      return
    end
    if not first then
      lua_redis.redis_make_request(task, redis_params, key, true, function() end, "SETEX", { key, tostring(limit * 4 + 86400), tostring(now) })
    end
    task:insert_result("SPAMBUNTU_AUTH_DEFER", 0.0, reasons[1])
    task:set_pre_result("soft reject", DEFER_MESSAGE, "spambuntu_auth")
  end, "GET", { key })
end

local function evaluate(task)
  if is_internal(task) then return end
  local result = lib.decide(read_task(task), conf)
  for _, name in ipairs(result.remove) do task:remove_result(name) end
  for _, item in ipairs(result.insert) do task:insert_result(item[1], item[2], item[3]) end
  if #result.defer > 0 and not task:has_pre_result() then defer(task, result.defer) end
end

local id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_AUTH",
  type = "callback",
  flags = "nostat",
  score = 0.0,
  callback = function(task)
    local good, err = pcall(evaluate, task)
    if not good then rspamd_logger.errx(task, "spambuntu_auth : évaluation impossible (%s)", err) end
  end,
  augmentations = { lua_util.dns_timeout_augmentation(rspamd_config) },
})
-- ARC_SIGNED avant nous : le scellement doit rapporter le vrai résultat, avant nos exceptions.
for _, dependency in ipairs({ "SPF_CHECK", "DKIM_CHECK", "DMARC_CHECK", "ARC_CHECK", "ARC_SIGNED" }) do
  rspamd_config:register_dependency("SPAMBUNTU_AUTH", dependency)
end
for name, description in pairs({
  SPAMBUNTU_POLICY_REJECT_AUTH = "Politique d'authentification : rejeter",
  SPAMBUNTU_POLICY_QUARANTINE_AUTH = "Politique d'authentification : quarantaine",
  SPAMBUNTU_POLICY_TAG_AUTH = "Politique d'authentification : marquer",
  SPAMBUNTU_AUTH_REQUIRED = "Domaine qui doit toujours être authentifié",
  SPAMBUNTU_AUTH_EXEMPT = "Exception d'authentification appliquée",
  SPAMBUNTU_ARC_TRUSTED = "Échec dû à un transitaire de confiance (ARC)",
  SPAMBUNTU_AUTH_DEFER = "Authentification invérifiable pour le moment",
}) do
  rspamd_config:register_symbol({ name = name, type = "virtual", parent = id, score = 0.0, description = description })
end
rspamd_config:register_symbol({ name = "SPAMBUNTU_AUTH_OWN_SPOOF", type = "virtual", parent = id, score = 1.0,
                                description = "Domaine protégé utilisé par un expéditeur non authentifié" })
