"""Drop the firewall in front of your own FastAPI chat endpoint."""
from fastapi import FastAPI
from pydantic import BaseModel

from src.promptfirewall.realtime import FirewallConfig
from src.promptfirewall.realtime.middleware import PromptFirewallMiddleware

app = FastAPI()
app.add_middleware(PromptFirewallMiddleware, config=FirewallConfig(),
                   paths=("/chat",))


class ChatRequest(BaseModel):
    messages: list[dict]


@app.post("/chat")
def chat(req: ChatRequest):
    # Only reached when the firewall verdict is ALLOW or FLAG.
    # Replace with your real model call, then check_output() the reply.
    return {"reply": "hello from your model"}
