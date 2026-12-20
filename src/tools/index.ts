import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import { NETWORK_SPECS } from './network.js';
import { READ_SPECS } from './read.js';
import { ROUTING_SPECS } from './routing.js';
import { VPN_SPECS } from './vpn.js';
import { ADMIN_SPECS } from './admin.js';
import { POLICY_SPECS } from './policies.js';
import { buildTool, runSpec } from './spec.js';
import type { ToolSpec } from './spec.js';
import type { CallToolResult } from './types.js';

export const ALL_SPECS: ToolSpec[] = [...READ_SPECS, ...NETWORK_SPECS, ...ROUTING_SPECS, ...VPN_SPECS, ...ADMIN_SPECS, ...POLICY_SPECS];

export const ALL_TOOLS: Tool[] = ALL_SPECS.map(buildTool);

/** For the MCP host's `read_tools`. There are no write tools. */
export const READ_TOOL_NAMES: readonly string[] = ALL_SPECS.map((s) => s.name);

const SPEC_BY_NAME = new Map(ALL_SPECS.map((s) => [s.name, s]));

export async function dispatchToolCall(name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  const spec = SPEC_BY_NAME.get(name);
  if (!spec) return { content: [{ type: 'text', text: `Unknown tool: ${name}` }], isError: true };
  return runSpec(spec, args);
}
