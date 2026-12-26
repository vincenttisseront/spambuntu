-- Spambuntu : copie de chaque message accepté vers l'archive (service local spambuntu-archived).
-- Post-filtre 28 : après les règles (20) et la rétention du sandbox (25), le sort du message est connu ; avant la réécriture (30), la copie est le
-- message tel que la passerelle l'a reçu. Un message refusé ou différé n'est pas archivé : il n'a jamais été accepté.
-- L'archive ne décide de rien. Quel que soit son état, le message suit son cours ; SPAMBUNTU_ARCHIVE dit au journal ce qui s'est passé, et
-- spambuntu-archive (root) y retrouve les messages livrés sans copie.
local rspamd_http = require "rspamd_http"
local rspamd_logger = require "rspamd_logger"
local rspamd_util = require "rspamd_util"
local ucl = require "ucl"

local CONF = "/etc/rspamd/local.d/spambuntu-archive.json"      -- écrit par la section « archive » ; absent : aucune copie
local URL = "http://127.0.0.1:11347/record"
local TIMEOUT, PAUSE = 10.0, 30
local MAX_RCPTS = 5000

local parser = ucl.parser()
local conf = parser:parse_file(CONF) and parser:get_object() or nil
if type(conf) ~= "table" or conf.enabled ~= true then return end
local budget = dofile("/etc/rspamd/spambuntu/budget_lib.lua")
local paused_until = 0                                          -- service muet : on ne fait pas attendre chaque message (par processus de Rspamd)

local function addresses(list, limit)
  local out = {}
  for _, a in ipairs(list or {}) do
    if a.addr and a.addr ~= "" and #out < limit then out[#out + 1] = tostring(a.addr):sub(1, 320) end
  end
  return out
end

-- « in », « out », ou nil : message de la passerelle elle-même (résumé, avis), nouvelle analyse ou essai demandés par l'administrateur.
local function direction(task)
  if task:get_request_header("X-Spambuntu-Rescan") or task:get_request_header("X-Spambuntu-Test") then return nil end
  if task:get_user() then return "out" end
  local ip = task:get_from_ip()
  if not ip or not ip:is_valid() then return nil end
  local text = tostring(ip)
  if text:match("^127%.") or text == "::1" then return nil end
  return ip:is_local() and "out" or "in"
end

-- Sort du message, ou nil s'il n'est pas accepté. « discard » : Postfix répond 250 à l'expéditeur, le message a donc bien été reçu.
local function fate(task)
  local action = tostring(task:get_metric_action())
  if task:get_mempool():get_variable("spambuntu_sandbox_hold") then return "quarantine" end
  if action == "no action" or action == "add header" or action == "rewrite subject" or action == "quarantine" then return action end
  local rule = task:get_symbol("SPAMBUNTU_RULE")
  for _, option in ipairs(type(rule) == "table" and rule[1] and rule[1].options or {}) do
    if option == "do:discard" then return "discard" end
  end
  return nil
end

local id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_ARCHIVE_COPY",
  type = "postfilter",
  priority = 28,
  flags = "nostat,ignore_passthrough",
  callback = function(task)
    local way = direction(task)
    if not way then return task:insert_result("SPAMBUNTU_ARCHIVE", 0.0, "hors") end
    local action = fate(task)
    if not action then return end
    local ip = task:get_from_ip()
    local meta = {
      dir = way, action = action, qid = tostring(task:get_queue_id() or ""), mid = tostring(task:get_message_id() or ""):sub(1, 400),
      from = addresses(task:get_from("smtp"), 1)[1] or "", rcpts = addresses(task:get_recipients("smtp"), MAX_RCPTS),
      ip = ip and ip:is_valid() and tostring(ip) or "", user = tostring(task:get_user() or ""):sub(1, 200),
    }
    -- spambuntu-archive (root) lit cette ligne, pas le bilan de Rspamd : l'expéditeur choisit une partie du bilan, il peut l'imiter ou le faire couper.
    -- Une ligne de journal a une longueur limitée : destinataires en nombre borné, et leur total.
    local function missed(why)
      local rcpts = {}
      for i = 1, math.min(#meta.rcpts, 15) do rcpts[i] = meta.rcpts[i] end
      local seen = { dir = way, action = action, qid = meta.qid, mid = meta.mid:sub(1, 200), from = meta.from, rcpts = rcpts, count = #meta.rcpts, ip = meta.ip, user = meta.user }
      rspamd_logger.warnx(task, "spambuntu_archive : message non archivé (%s) %s", why, (ucl.to_format(seen, "json-compact"):gsub("[\r\n]", " ")))
      task:insert_result("SPAMBUNTU_ARCHIVE", 0.0, "echec:" .. why)
    end
    local now = rspamd_util.get_time()
    if now < paused_until then return missed("service muet") end
    local wait = budget.allow(task, TIMEOUT)
    if not wait then return missed("délai du message épuisé") end
    rspamd_http.request({
      task = task,
      url = URL,
      method = "POST",
      body = { ucl.to_format(meta, "json-compact") .. "\n", task:get_content() },
      timeout = wait,
      callback = function(err, code, body)
        if err then
          -- Refusé tout de suite (service arrêté) : rien à ménager. Muet : les messages suivants ne l'attendent pas pendant 30 secondes.
          if rspamd_util.get_time() - now > wait / 2 then paused_until = rspamd_util.get_time() + PAUSE end
          return missed("service indisponible")
        end
        if code ~= 200 then
          return missed(code == 507 and "plus de place" or code == 413 and "message trop volumineux" or code == 503 and "service débordé" or "écriture impossible")
        end
        task:insert_result("SPAMBUNTU_ARCHIVE", 0.0, tostring(body):find('"state": "ok"', 1, true) and "ok" or "hors")
      end,
    })
  end,
})
rspamd_config:set_metric_symbol({ name = "SPAMBUNTU_ARCHIVE_COPY", score = 0.0, description = "Copie vers l'archive" })
rspamd_config:register_symbol({ name = "SPAMBUNTU_ARCHIVE", type = "virtual", parent = id, score = 0.0, description = "Archive : ok, hors périmètre ou échec" })
