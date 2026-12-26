-- Spambuntu : pièces jointes (service local spambuntu-filed) et suites données aux détections de ClamAV.
-- Filtre normal, après DMARC (une exception d'expéditeur exige un message authentifié), avant l'IA et les règles. Le module
-- n'ajoute que des symboles et la liste des pièces à retirer. Seule exception, le refus temporaire, qu'aucune règle ne sait exprimer :
-- service débordé (demandé par le service, un petit nombre de fois par message) ou service arrêté si l'administrateur l'a choisi.
local rspamd_http = require "rspamd_http"
local rspamd_logger = require "rspamd_logger"
local rspamd_util = require "rspamd_util"
local hash = require "rspamd_cryptobox_hash"
local ucl = require "ucl"

local URL = "http://127.0.0.1:11342/"
local AV_CONF = "/etc/rspamd/local.d/spambuntu-antivirus.json"
local CONF = "/etc/rspamd/local.d/spambuntu-files.json"        -- { service_down, incomplete }, écrit par la section « attachments »
local TIMEOUT = 26.0
local DEFER_MESSAGE = "Attachments could not be scanned, please try again later"
local POLICY = { reject = "SPAMBUNTU_POLICY_REJECT_ATT", quarantine = "SPAMBUNTU_POLICY_QUARANTINE_ATT", tag = "SPAMBUNTU_POLICY_TAG_ATT" }

local SYMBOLS = {
  "FILE_MALICIOUS", "FILE_SUSPICIOUS", "FILE_PHISHING", "FILE_DISGUISED", "FILE_OBSERVED", "FILE_STRIP", "FILE_INCOMPLETE", "FILE_ERROR",
  "FILE_TYPE_EXECUTABLE", "FILE_TYPE_SCRIPT", "FILE_TYPE_SHORTCUT", "FILE_TYPE_DISK_IMAGE", "FILE_TYPE_OFFICE_MACRO", "FILE_TYPE_PDF_ACTIVE",
  "FILE_TYPE_ENCRYPTED", "FILE_TYPE_UNREADABLE", "FILE_TYPE_HTML", "FILE_TYPE_ONENOTE",
  "YARA_MALWARE", "YARA_SUSPICIOUS", "YARA_OBSERVED", "HASH_BLOCKED", "HASH_ALLOWED",
  "POLICY_REJECT_ATT", "POLICY_QUARANTINE_ATT", "POLICY_TAG_ATT",
}
-- Déclarés par le module « antivirus » de Rspamd quand ClamAV est actif, ici sinon (le service peut aussi les ajouter).
local CLAMAV = { "CLAMAV_MALWARE", "CLAMAV_OBSERVED", "CLAMAV_DOUBTFUL", "CLAMAV_ENCRYPTED", "CLAMAV_MACRO", "CLAMAV_ERROR" }
local known = {}
for _, list in ipairs({ SYMBOLS, CLAMAV }) do
  for _, name in ipairs(list) do known["SPAMBUNTU_" .. name] = true end
end

local function read_json(text)
  local parser = ucl.parser()
  if not parser:parse_string(tostring(text)) then return nil end
  local data = parser:get_object()
  return type(data) == "table" and data or nil
end

local conf_parser = ucl.parser()
local conf = conf_parser:parse_file(CONF) and conf_parser:get_object() or {}
local internal_lib = dofile("/etc/rspamd/spambuntu/internal_lib.lua")
local nodes = internal_lib.load()

local function defer(task)
  if not task:has_pre_result() then task:set_pre_result("soft reject", DEFER_MESSAGE, "spambuntu_files") end
end

-- Service arrêté, injoignable ou muet : rien n'a été analysé, et ce message n'y est pour rien.
local function service_down(task, why)
  task:insert_result("SPAMBUNTU_FILE_ERROR", 0.0, why)
  if conf.service_down == "defer" then return defer(task) end
  if POLICY[conf.service_down] then task:insert_result(POLICY[conf.service_down], 0.0, "analyse impossible : " .. why) end
end

local function address(list)
  return list and list[1] and list[1].addr and list[1].addr:lower() or ""
end

-- Les règles ne s'appliquent pas au courrier envoyé par vos serveurs ou par un utilisateur authentifié : l'analyse non plus. Exception, le
-- courrier entre boîtes d'un nœud appairé : il a ses propres règles.
local function is_internal(task)
  if internal_lib.kind(task, nodes) then return false end
  if task:get_user() then return true end
  local ip = task:get_from_ip()
  return ip and ip:is_valid() and ip:is_local()
end

local function aligned(a, b)
  if a == "" or b == "" then return false end
  return a == b or a:sub(-(#b + 1)) == "." .. b or b:sub(-(#a + 1)) == "." .. a
end

local function context(task)
  local mime_from, env_from = address(task:get_from("mime")), address(task:get_from("smtp"))
  local authenticated = task:has_symbol("DMARC_POLICY_ALLOW")
    or (task:has_symbol("R_SPF_ALLOW") and aligned(mime_from:match("@(.+)$") or "", env_from:match("@(.+)$") or ""))
  -- Au-delà de 20 Ko d'adresses, aucune n'est transmise : une liste coupée ferait croire que tous les destinataires sont exemptés.
  -- Tout est borné : au-delà de 64 Ko d'en-tête HTTP, le service refuse la demande et le message ne serait pas analysé.
  local recipients, size = {}, 0
  for _, r in ipairs(task:get_recipients("smtp") or {}) do
    recipients[#recipients + 1] = (r.addr or ""):lower()
    size = size + #recipients[#recipients]
  end
  if size > 20000 then recipients = {} end
  local data = { qid = tostring(task:get_queue_id() or ""), mid = tostring(task:get_message_id() or ""):sub(1, 400), sender = (mime_from ~= "" and mime_from or env_from):sub(1, 320),
                 authenticated = authenticated and true or false, recipients = recipients }
  return tostring(rspamd_util.encode_base64(ucl.to_format(data, "json-compact")))
end

-- Y a-t-il autre chose qu'un corps en texte ou en HTML ? (« begin 644 » : pièce uuencodée, encore ouverte par Outlook)
local function has_files(task)
  for _, part in ipairs(task:get_parts() or {}) do
    if not part:is_multipart() then
      local kind, subtype = part:get_type()
      local body = kind == "text" and (subtype == "plain" or subtype == "html") and not part:get_filename() and not part:is_attachment()
      if not body then return true end
      local start = part:get_content()
      if start and #start > 0 and tostring(#start > 512 and start:span(1, 512) or start):find("%z") then return true end      -- octets nuls : pas du texte
      if subtype == "plain" then
        local content = part:get_content()
        if content and #content < 30000000 and tostring(content):find("begin %d%d%d%d? [^\r\n]+\r?\n[!-`]") then return true end
      end
    end
  end
  return false
end

-- Pièces vues par Rspamd mais pas par le service : deux lecteurs ne comprennent pas toujours de la même façon un message volontairement mal
-- formé (délimiteur en double, ligne parasite dans les en-têtes…), et la messagerie du destinataire peut suivre l'un ou l'autre.
local MAX_MISSED = 10
local function missed_parts(task, seen)
  local known_digest, out, left = {}, {}, 0
  for _, digest in ipairs(seen) do known_digest[digest] = true end
  for _, part in ipairs(task:get_parts() or {}) do
    local kind, name = part:get_type(), part:get_filename() or ""
    if not part:is_multipart() and kind ~= "message" and (kind ~= "text" or name ~= "") then
      local content = part:get_content()
      if content and #content > 0 then
        local h = hash.create_specific("sha256")
        h:update(content)
        if not known_digest[h:hex()] and #out >= MAX_MISSED then
          left = left + 1
        elseif not known_digest[h:hex()] then
          known_digest[h:hex()] = true
          local safe = name:gsub("[^%w._-]", function(c) return string.format("%%%02X", c:byte()) end):sub(1, 900)
          out[#out + 1] = "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*=utf-8''" .. (safe ~= "" and safe or "piece")
            .. "\r\nContent-Transfer-Encoding: base64\r\n\r\n" .. tostring(rspamd_util.encode_base64(content, 76))
        end
      end
    end
  end
  return out, left
end

local id
id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_FILES",
  type = "normal",
  flags = "nostat",
  augmentations = { string.format("timeout=%f", TIMEOUT) },
  callback = function(task)
    if is_internal(task) then return end
    local good, wanted = pcall(has_files, task)
    if not good then rspamd_logger.errx(task, "spambuntu_files : structure illisible (%s)", wanted) end
    if good and not wanted then return end                -- en cas de doute, le message est analysé
    task:cache_set("spambuntu_files", "attente")
    local meta, lists, pending = context(task), { strip = {}, allowed = {}, accepted = {} }, 0
    local function ask(body, last)
      pending = pending + 1
      rspamd_http.request({
        task = task,
        url = URL .. "analyze",
        method = "POST",
        body = body,
        timeout = TIMEOUT,
        headers = { ["X-Context"] = meta },
        callback = function(err, code, answer)
          pending = pending - 1
          if pending == 0 then task:cache_set("spambuntu_files", "fini") end
          local res = not err and code == 200 and read_json(answer)
          if not res or not res.ok then
            rspamd_logger.warnx(task, "spambuntu_files : service indisponible (%s)", err or code)
            return service_down(task, "service indisponible")
          end
          if res.defer == true then defer(task) end
          for _, item in ipairs(type(res.symbols) == "table" and res.symbols or {}) do
            if type(item.name) == "string" and known[item.name] then
              task:insert_result(item.name, 0.0, unpack(type(item.options) == "table" and item.options or {}))
            end
          end
          -- Contrat commun : seul spambuntu-linkd réécrit les messages ; on lui donne les empreintes des pièces à retirer.
          -- Le sandbox tient compte des pièces retirées et de celles que l'administrateur a acceptées.
          for key, variable in pairs({ strip = "spambuntu_strip", allowed = "spambuntu_files_allowed", accepted = "spambuntu_files_accepted" }) do
            local list = lists[key]
            for _, digest in ipairs(type(res[key]) == "table" and res[key] or {}) do
              if type(digest) == "string" and digest:match("^%x+$") and #digest == 64 then list[#list + 1] = digest end
            end
            -- Retirer une pièce à cause de son type vise le courrier d'inconnus : entre collègues, seul un vrai danger compte (règles « internal_ »).
            if #list > 0 and not (key == "strip" and internal_lib.kind(task, nodes)) then task:get_mempool():set_variable(variable, ucl.to_format(list, "json-compact")) end
          end
          if not last and type(res.seen) == "table" then
            local good_parts, parts, left = pcall(missed_parts, task, res.seen)
            for _, part in ipairs(good_parts and parts or {}) do ask(part, true) end
            if good_parts and left > 0 and not task:has_symbol("SPAMBUNTU_FILE_INCOMPLETE") then
              task:insert_result("SPAMBUNTU_FILE_INCOMPLETE", 0.0, "trop de pièces")
              local policy = POLICY[conf.incomplete or "quarantine"]
              if policy then task:insert_result(policy, 0.0, "analyse incomplète : trop de pièces") end
            end
          end
        end,
      })
    end
    ask(task:get_content(), false)
  end,
})
rspamd_config:set_metric_symbol({ name = "SPAMBUNTU_FILES", score = 0.0, description = "Analyse des pièces jointes" })
rspamd_config:register_dependency("SPAMBUNTU_FILES", "DMARC_CHECK")
rspamd_config:register_dependency("SPAMBUNTU_FILES", "SPF_CHECK")

for _, name in ipairs(SYMBOLS) do
  rspamd_config:register_symbol({ name = "SPAMBUNTU_" .. name, type = "virtual", parent = id, score = 0.0, description = "Pièces jointes : " .. name:lower() })
end

-- Rspamd interrompt les filtres quand le délai du message est dépassé : la réponse n'arrivera plus, l'analyse le dit.
rspamd_config:register_symbol({
  name = "SPAMBUNTU_FILES_LATE",
  type = "postfilter",
  priority = 5,
  flags = "nostat",
  callback = function(task)
    if task:cache_get("spambuntu_files") == "attente" then service_down(task, "délai dépassé") end
  end,
})
rspamd_config:set_metric_symbol({ name = "SPAMBUNTU_FILES_LATE", score = 0.0, description = "Analyse des pièces jointes : délai dépassé" })

-- ClamAV : les actions « rejeter » et « marquer » passent par les symboles de politique ; « quarantaine » par la classe « logiciel malveillant ».
local parser = ucl.parser()
local av = parser:parse_file(AV_CONF) and parser:get_object() or {}
if not av.enabled then
  for _, name in ipairs(CLAMAV) do
    rspamd_config:register_symbol({ name = "SPAMBUNTU_" .. name, type = "virtual", parent = id, score = 0.0, description = "ClamAV : " .. name:lower() })
  end
  return
end

local main = (av.action == "quarantine" or av.action == "reject") and "SPAMBUNTU_CLAMAV_MALWARE" or "SPAMBUNTU_CLAMAV_OBSERVED"

local function follow(task, symbol, action, doubtful)
  local found = task:get_symbol(symbol)
  if not found then return end
  local options = found[1] and found[1].options or {}
  local threat = tostring(options[1] or "détection"):gsub("[%[%];,\r\n]", " "):sub(1, 120)
  if POLICY[action] then task:insert_result(POLICY[action], 0.0, "ClamAV : " .. threat) end
  rspamd_http.request({
    task = task, url = URL .. "event", method = "POST", timeout = 2.0, headers = { ["X-Context"] = context(task) },
    body = ucl.to_format({ threat = threat, action = tostring(action), doubtful = doubtful }, "json-compact"), callback = function() end,
  })
end

rspamd_config:register_symbol({
  name = "SPAMBUNTU_CLAMAV_POLICY",
  type = "normal",
  flags = "nostat",
  callback = function(task)
    if is_internal(task) then return end
    follow(task, main, av.action, false)
    for _, name in ipairs({ "SPAMBUNTU_CLAMAV_DOUBTFUL", "SPAMBUNTU_CLAMAV_ENCRYPTED", "SPAMBUNTU_CLAMAV_MACRO" }) do
      follow(task, name, av.doubtful, true)
    end
  end,
})
rspamd_config:set_metric_symbol({ name = "SPAMBUNTU_CLAMAV_POLICY", score = 0.0, description = "Suites données aux détections de ClamAV" })
rspamd_config:register_dependency("SPAMBUNTU_CLAMAV_POLICY", main)
rspamd_config:register_dependency("SPAMBUNTU_CLAMAV_POLICY", "DMARC_CHECK")
