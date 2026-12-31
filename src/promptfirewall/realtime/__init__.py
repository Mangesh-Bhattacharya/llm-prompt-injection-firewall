"""Real-time prompt-injection firewall: input/output checks before and after
the model call, with measured latency. Official part of promptfirewall;
see the "Real-Time Firewall" section of the root README."""

from .config import FirewallConfig
from .engine import CheckResult, PromptFirewall, Verdict

__all__ = ["CheckResult", "FirewallConfig", "PromptFirewall", "Verdict"]
