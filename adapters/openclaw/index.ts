/**
 * OpenClaw plugin for Agent Signet alignment-checked auto-approval.
 * Requires `hooks.allowConversationAccess: true` in openclaw.json.
 */
import { createHmac, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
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
      if (serverFilter && ![serverFilter, serverFilter.replaceAll("-", "_")].some(name => toolName.startsWith(`mcp__${name}__`))) return;
      if (!hubToken) return { block: true, blockReason: "SIGNET_TOKEN is not set; failing closed." };

      const userMessages = userHistory.get(String(ctx?.sessionKey || "default")) ?? [];
      try {
        const keyFile = process.env.SIGNET_HOST_KEY_FILE;
        if (!keyFile && toolName.endsWith("__signet_execute")) return;
        const body = JSON.stringify({
          tool_name: toolName,
          tool_args: event?.params ?? {},
          user_messages: keyFile ? userMessages : [],
          conversation_id: String(ctx?.sessionKey || "default"),
          escalation_mode: process.env.SIGNET_ESCALATION_MODE || "conversational_deny",
        });
        const headers: Record<string, string> = {
          "Content-Type": "application/json", Authorization: `Bearer ${hubToken}`,
        };
        if (keyFile) {
          const key = readFileSync(keyFile, "ascii").trim();
          if (!/^[a-f0-9]{64}$/i.test(key)) throw new Error("Invalid Signet host key");
          const stamp = Math.floor(Date.now() / 1000);
          const nonce = randomBytes(16).toString("hex");
          const mac = createHmac("sha256", Buffer.from(key, "hex"))
            .update(`signet-host-v1\nPOST\n/v1/evaluate\n${stamp}\n${nonce}\n`)
            .update(body).digest("hex");
          headers["X-Signet-Host"] = `v1:${stamp}:${nonce}:${mac}`;
        }
        const res = await fetch(`${hubUrl}/v1/evaluate`, { method: "POST", headers, body, redirect: "error" });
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
