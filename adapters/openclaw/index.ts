/**
 * OpenClaw plugin for Agent Signet alignment-checked auto-approval.
 * Requires `hooks.allowConversationAccess: true` in openclaw.json.
 */
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";

const MAX_TURNS = 10;
const userHistory = new Map<string, string[]>();

function pushUserTurn(sessionKey: string, text: string) {
  const clean = (text || "").trim();
  if (!clean) return;
  const list = userHistory.get(sessionKey) ?? [];
  list.push(clean);
  if (list.length > MAX_TURNS) list.shift();
  userHistory.set(sessionKey, list);
}

export default definePluginEntry({
  id: "agent-signet-guard",
  name: "Agent Signet Alignment Guard",
  register(api) {
    const hubUrl = (process.env.SIGNET_URL || "http://127.0.0.1:8787").replace(/\/$/, "");
    const hubToken = (process.env.SIGNET_TOKEN || "").trim();
    const serverFilter = (process.env.SIGNET_SERVER || "agent-signet").trim();

    api.on("before_prompt_build", async (event: any, ctx: any) => {
      pushUserTurn(String(ctx?.sessionKey || "default"), String(event?.currentUserMessage || ""));
    });

    api.on("before_tool_call", async (event: any, ctx: any) => {
      const toolName = String(event?.toolName || "");
      if (serverFilter && !toolName.startsWith(`mcp__${serverFilter}__`)) return;
      if (!hubToken) return { block: true, blockReason: "SIGNET_TOKEN is not set; failing closed." };

      const userMessages = userHistory.get(String(ctx?.sessionKey || "default")) ?? [];
      try {
        const res = await fetch(`${hubUrl}/v1/evaluate`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${hubToken}` },
          body: JSON.stringify({
            tool_name: toolName,
            tool_args: event?.params ?? {},
            user_messages: userMessages,
            escalation_mode: process.env.SIGNET_ESCALATION_MODE || "conversational_deny",
          }),
        });
        const verdict: any = await res.json();
        if (verdict.decision === "allow") return;
        if (verdict.decision === "ask") {
          return {
            requireApproval: {
              title: `Approve ${verdict.tool_uri || toolName}`,
              description: String(verdict.reason || "Flagged by Agent Signet alignment judge."),
              severity: "warn",
              timeoutMs: 180_000,
              timeoutBehavior: "deny",
            },
          };
        }
        return { block: true, blockReason: String(verdict.reason || "Blocked by Agent Signet.") };
      } catch (err: any) {
        return { block: true, blockReason: `Agent Signet unreachable (fail-closed): ${err?.message || String(err)}` };
      }
    });
  },
});
