-- Spambuntu : temps laissé aux moteurs lents (liens, sandbox, IA) pour un même message.
-- Quand le délai d'analyse de Rspamd est dépassé, les post-filtres restants sont abandonnés, règles de filtrage comprises : le message
-- partirait sans décision. Chaque moteur demande donc ici combien de temps il peut encore attendre ; les règles, la rétention et la
-- réécriture gardent toujours leur part. Délai total : section « threats » (TASK_TIMEOUT).
local rspamd_util = require "rspamd_util"

local M = { DEADLINE = 150 }            -- secondes depuis l'arrivée du message ; au-delà, plus aucun moteur n'est interrogé

-- Attente accordée (au plus `wanted`), ou nil s'il est trop tard.
function M.allow(task, wanted)
  local left = M.DEADLINE - (rspamd_util.get_time() - task:get_timeval(true))
  if left < 1 then return nil end
  return math.min(wanted, left)
end

return M
