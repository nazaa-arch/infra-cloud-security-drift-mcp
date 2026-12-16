/**
 * TypeScript Read-Only MCP Server Bridge
 *
 * Mirrors the Python ReadOnlyDriftMcpServer tool surface using @modelcontextprotocol/sdk
 * and delegates read-only audits/drift checks to `python -m drift_mcp` when invoked.
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";

const execFileAsync = promisify(execFile);

async function runDriftCli(args: string[]): Promise<unknown> {
  const { stdout } = await execFileAsync("python", ["-m", "drift_mcp", ...args], {
    maxBuffer: 4 * 1024 * 1024,
  });
  return JSON.parse(stdout);
}

const server = new Server(
  {
    name: "infra-cloud-security-drift-mcp-ts",
    version: "0.1.0",
  },
  {
    capabilities: {
      tools: {},
    },
  }
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: "audit_workspace",
      description: "Read-only audit across IAM, Docker, and Kubernetes configs.",
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string", description: "Target directory or file." },
          domain: {
            type: "string",
            enum: ["all", "iam", "docker", "kubernetes"],
          },
        },
      },
    },
    {
      name: "detect_security_drift",
      description: "Compare current scan against baseline and report cross-session drift.",
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string" },
          block_on: {
            type: "string",
            enum: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
          },
        },
      },
    },
    {
      name: "evaluate_approval_gate",
      description: "Evaluate whether unapproved security drift blocks release/baseline promotion.",
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string" },
          block_on: {
            type: "string",
            enum: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
          },
        },
      },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args = {} } = request.params;
  const targetPath = typeof args.path === "string" ? args.path : ".";

  if (name === "audit_workspace") {
    const domain = typeof args.domain === "string" ? args.domain : "all";
    const result = await runDriftCli(["audit", targetPath, "--domain", domain, "--format", "json"]);
    return {
      content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
    };
  }

  if (name === "detect_security_drift") {
    const blockOn = typeof args.block_on === "string" ? args.block_on : "HIGH";
    const result = await runDriftCli(["drift", targetPath, "--block-on", blockOn, "--format", "json"]);
    return {
      content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
    };
  }

  if (name === "evaluate_approval_gate") {
    const blockOn = typeof args.block_on === "string" ? args.block_on : "HIGH";
    try {
      const result = await runDriftCli(["gate", targetPath, "--block-on", blockOn, "--format", "json"]);
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
      };
    } catch (err: unknown) {
      const stdout = (err as { stdout?: string })?.stdout;
      if (stdout) {
        return {
          content: [{ type: "text", text: stdout }],
        };
      }
      throw err;
    }
  }

  throw new Error(`Unknown read-only MCP tool: ${name}`);
});

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error("Failed to start TypeScript MCP bridge:", error);
  process.exit(1);
});
