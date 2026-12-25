"""Lu par gunicorn au démarrage (répertoire de travail de l'unité systemd) : journaux sans jeton, voir common/spambuntu_weblog.py."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "common"))
from spambuntu_weblog import journal  # noqa: E402

logger_class = journal
