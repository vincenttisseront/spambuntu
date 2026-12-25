-- Spambuntu : signatures DKIM et ARC calculées en tout dernier, sur le message tel qu'il part.
--
-- Rspamd signe pendant les filtres, donc AVANT la réécriture (mention légale, pièce retirée, bannière) : la signature porterait sur un
-- texte qui n'existe plus. Ce module suspend DKIM_SIGNED et ARC_SIGNED pendant les filtres, puis appelle les mêmes fonctions de Rspamd
-- dans un post-filtre placé après la réécriture. Les réglages restent ceux des modules dkim_signing et arc ; sans clé, rien ne change.
local rspamd_logger = require "rspamd_logger"

local NAMES = { "DKIM_SIGNED", "ARC_SIGNED" }
local signers = {}                          -- symbole -> fonction de signature de Rspamd

local id = rspamd_config:register_symbol({
  name = "SPAMBUNTU_SIGN",
  type = "postfilter",
  priority = 40,
  flags = "nostat,ignore_passthrough",
  callback = function(task)
    for _, name in ipairs(NAMES) do
      if signers[name] then
        local good, err = pcall(signers[name], task)
        if not good then rspamd_logger.errx(task, "spambuntu_sign : %s impossible (%s)", name, err) end
      end
    end
  end,
})

-- Les modules de Rspamd sont chargés après ce fichier : leurs fonctions ne sont connues qu'à la fin de la configuration. Une condition,
-- elle, doit être posée maintenant (plus tard, Rspamd 3.8.1 s'arrête) ; tant que la fonction n'est pas connue, elle laisse tout passer.
if id then
  for _, name in ipairs(NAMES) do
    rspamd_config:add_condition(name, function() return signers[name] == nil end)
  end
  rspamd_config:add_post_init(function(cfg)
    for _, name in ipairs(NAMES) do
      local ok, callback = pcall(function() return cfg:get_symbol_callback(name) end)
      if ok and type(callback) == "function" then
        signers[name] = callback
        rspamd_logger.infox(cfg, "spambuntu_sign : %s calculé après la réécriture", name)
      end
    end
  end)
end
