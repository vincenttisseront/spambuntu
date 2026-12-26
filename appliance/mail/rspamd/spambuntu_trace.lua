-- Spambuntu : repère des messages remis à un nœud Boîtes appairé, pour pouvoir les retirer après coup (mail/spambuntu_recall.py).
--
-- Post-filtre 26, après les règles (20) et la rétention du sandbox (25). Chaque message qui part vers un nœud reçoit un en-tête X-Spambuntu-Id
-- tiré au hasard ; celui que l'expéditeur aurait mis est retiré. Le registre (qui, quand, quel message de la file) est écrit directement
-- par ce module : rien n'y est relu du journal, où un expéditeur peut glisser du texte. Un Message-ID, lui, se copie : il ne désigne rien.
-- Registre impossible à écrire : le message suit son cours sans repère.
local rspamd_logger = require "rspamd_logger"
local rspamd_util = require "rspamd_util"
local ucl = require "ucl"

local HEADER = "X-Spambuntu-Id"
local LOG = "/var/log/spambuntu/relais/messages.jsonl"
local MAX_RCPTS = 1000                          -- comme Postfix ; au-delà, le nœud ne chercherait que dans ces boîtes
local PASSES = { ["no action"] = true, ["add header"] = true, ["rewrite subject"] = true, ["greylist"] = true, ["quarantine"] = true }

local lib = dofile("/etc/rspamd/spambuntu/internal_lib.lua")
local nodes = lib.load()
if not next(nodes.all) then return end

local function register(entry)
  local fh, err = io.open(LOG, "a")
  if not fh then return err end
  fh:setvbuf("full", 1048576)                   -- une seule écriture : plusieurs processus ajoutent au même fichier
  local good, why = fh:write(ucl.to_format(entry, "json-compact"):gsub("[\r\n]", " ") .. "\n")
  local closed = fh:close()
  if not good or not closed then return why or "écriture impossible" end
  return nil
end

rspamd_config:register_symbol({
  name = "SPAMBUNTU_TRACE",
  type = "postfilter",
  priority = 26,
  flags = "nostat,ignore_passthrough",
  callback = function(task)
    local qid = tostring(task:get_queue_id() or "")
    if not qid:match("^%w+$") or not PASSES[task:get_metric_action()] or not lib.to_node(task, nodes) then return end
    local rcpts = {}
    for _, r in ipairs(task:get_recipients("smtp") or {}) do
      local address = tostring(r.addr or ""):lower()
      if #rcpts < MAX_RCPTS and #address <= 320 and nodes.all[address:match("@([^@]+)$") or ""] then rcpts[#rcpts + 1] = address end
    end
    local from, ident = task:get_from("smtp"), rspamd_util.random_hex(32)
    local err = register({ t = os.time(), id = ident, qid = qid, mid = tostring(task:get_message_id() or ""):sub(1, 400), sender = tostring(from and from[1] and from[1].addr or ""):sub(1, 320),
                           rcpts = rcpts })
    if err then
      rspamd_logger.errx(task, "spambuntu_trace : registre indisponible (%s), message sans repère", err)
      return task:set_milter_reply({ remove_headers = { [HEADER] = 0 } })
    end
    task:set_milter_reply({ remove_headers = { [HEADER] = 0 }, add_headers = { [HEADER] = ident } })
  end,
})
rspamd_config:set_metric_symbol({ name = "SPAMBUNTU_TRACE", score = 0.0, description = "Repère des messages remis à un nœud Boîtes" })
