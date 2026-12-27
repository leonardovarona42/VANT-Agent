from abc import ABC, abstractmethod


class CollectorBase(ABC):
    def __init__(self, cfg, agent_cfg):
        self.cfg = cfg or {}
        self.agent_cfg = agent_cfg or {}
        self._host_ip = self.agent_cfg.get("host_ip", "")
        self._host_name = self.agent_cfg.get("host_name", "")

    @property
    @abstractmethod
    def source_type(self):
        pass

    @abstractmethod
    def collect(self):
        """Return list[dict] normalized events."""
        pass

