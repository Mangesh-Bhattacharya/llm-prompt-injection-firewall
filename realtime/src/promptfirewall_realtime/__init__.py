"""Real-time LLM prompt-injection firewall."""
from .config import FirewallConfig
from .engine import CheckResult, PromptFirewall, Verdict

__version__ = "0.1.0"
__all__ = ["CheckResult", "FirewallConfig", "PromptFirewall", "Verdict",
           "__version__"]
