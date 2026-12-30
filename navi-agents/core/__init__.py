"""Navi Agents — shared core (db access, agents, registry, service layer)."""
__version__ = "1.0.0"

# Apply the Settings-page config store (hounds.config.json) before any module reads
# os.environ — core.llm binds its provider/model at import. See core/config_store.py.
try:
    from . import config_store as _config_store
    _config_store.bootstrap()
    from . import service as _service   # Workbench / Service: the saved mode (hounds.service.json)
    _service.bootstrap()
except Exception as _e:  # never block startup on a bad config file
    print("specialists config store:", _e)
