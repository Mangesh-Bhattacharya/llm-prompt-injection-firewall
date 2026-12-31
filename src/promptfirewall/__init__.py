"""promptfirewall - detect and block prompt injection attempts before they
reach an LLM, including the official real-time firewall
(src.promptfirewall.realtime) that checks input before the model call and
output on the way back."""

from .detector import AnalysisResult, PromptFirewall, Verdict
from .realtime import CheckResult as RealtimeCheckResult
from .realtime import FirewallConfig as RealtimeFirewallConfig
from .realtime import PromptFirewall as RealtimePromptFirewall

__all__ = [
    "PromptFirewall",
    "Verdict",
    "AnalysisResult",
    "RealtimePromptFirewall",
    "RealtimeFirewallConfig",
    "RealtimeCheckResult",
]
__version__ = "0.2.0"
