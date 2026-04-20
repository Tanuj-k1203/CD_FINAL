import chalk from "chalk";
import fs from "fs";
import path from "path";
import readline from "readline";

// ─── CONFIG ───────────────────────────────────────────────────────────────────
const OLLAMA_URL = "http://localhost:11434/api/chat";
const MODEL      = process.env.RBAC_MODEL || "llama3.1";   // override: RBAC_MODEL=llama3.2 node analyze.js

// ─── SAMPLE POLICIES ──────────────────────────────────────────────────────────
const SMALL_POLICY = `ROLE Cashier {
    CAN process_payment
    CAN view_ledger
}

ROLE Auditor {
    CAN review_ledger
    CAN view_ledger
}

ROLE Manager INHERITS Auditor {
    CAN approve_refund
    CAN process_payment
}

USER dave {
    ASSIGN Cashier
    ASSIGN Auditor
}

USER alice {
    ASSIGN Manager
}

SOD_CONSTRAINT {
    Cashier, Auditor
}`;

const LARGE_POLICY = `ROLE Guest {
    CAN view_public_content
    CAN browse_catalog
}

ROLE StandardUser INHERITS Guest {
    CAN post_content
    CAN edit_own_profile
}

ROLE BillingClerk {
    CAN view_invoices
    CAN process_refund
    CAN access_billing_info
}

ROLE BillingAuditor {
    CAN view_invoices
    CAN audit_transactions
    CAN generate_financial_report
}

ROLE FinanceManager INHERITS BillingAuditor {
    CAN approve_refund
    CAN process_refund
}

ROLE Developer {
    CAN push_code
    CAN view_logs
    CAN access_staging_db
}

ROLE SecurityAnalyst {
    CAN view_audit_logs
    CAN run_vulnerability_scan
    CAN access_production_db
}

USER bob {
    ASSIGN BillingClerk
    ASSIGN BillingAuditor
}

USER eve {
    ASSIGN SecurityAnalyst
    ASSIGN Developer
}

USER frank {
    ASSIGN FinanceManager
    ASSIGN BillingClerk
}

USER grace {
    ASSIGN StandardUser
    ASSIGN GhostRole
}

SOD_CONSTRAINT {
    BillingClerk, BillingAuditor
}

SOD_CONSTRAINT {
    Developer, SecurityAnalyst
}

SOD_CONSTRAINT {
    FinanceManager, BillingClerk
}`;

// ─── SYSTEM PROMPT ────────────────────────────────────────────────────────────
const SYSTEM_PROMPT = `You are an expert RBAC (Role-Based Access Control) security compiler and analyst.

You analyze RBAC DSL policies written in this format:
- ROLE <name> { CAN <permission> ... }
- ROLE <name> INHERITS <ParentRole> { CAN <permission> ... }
- USER <name> { ASSIGN <Role> ... }
- SOD_CONSTRAINT { <Role1>, <Role2> }

Your job:
1. Detect ALL security violations: SoD violations, circular inheritance, redundant permissions, privilege escalation via inheritance, undefined roles.
2. Explain in plain English how each flaw could harm a real organization.
3. Produce a COMPLETE corrected DSL policy ready to use.

IMPORTANT: Return ONLY a valid JSON object. No markdown, no backticks, no extra text before or after. Just raw JSON.

{
  "verdict": "BLOCKED" | "APPROVED_WITH_WARNINGS" | "APPROVED",
  "risk_score": <integer 0-100>,
  "issues": [
    {
      "type": "SoD Violation" | "Circular Inheritance" | "Redundant Permission" | "Privilege Escalation" | "Undefined Role",
      "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
      "affected": "<role or user name>",
      "description": "<what the flaw is>",
      "real_world_harm": "<concrete harm this enables>"
    }
  ],
  "fixed_policy": "<the complete corrected DSL with real newline characters>",
  "fix_summary": "<2-3 sentences summarizing what was changed and why>",
  "compliance_flags": ["<e.g. SOX violation>", "<e.g. HIPAA risk>"]
}`;

// ─── HELPERS ──────────────────────────────────────────────────────────────────
function divider(char = "─", len = 60) {
  return chalk.gray(char.repeat(len));
}

function severityColor(sev) {
  switch (sev) {
    case "CRITICAL": return chalk.bgRed.white.bold;
    case "HIGH":     return chalk.red.bold;
    case "MEDIUM":   return chalk.yellow.bold;
    case "LOW":      return chalk.cyan.bold;
    default:         return chalk.white;
  }
}

function verdictDisplay(verdict, score) {
  switch (verdict) {
    case "BLOCKED":
      console.log(chalk.bgRed.white.bold(`  ✕  BLOCKED  `) + chalk.red(`  Risk Score: ${score}/100`));
      break;
    case "APPROVED_WITH_WARNINGS":
      console.log(chalk.bgYellow.black.bold(`  ⚠  APPROVED WITH WARNINGS  `) + chalk.yellow(`  Risk Score: ${score}/100`));
      break;
    case "APPROVED":
      console.log(chalk.bgGreen.black.bold(`  ✓  APPROVED — CLEAN  `) + chalk.green(`  Risk Score: ${score}/100`));
      break;
    default:
      console.log(chalk.white(`  ?  UNKNOWN VERDICT  Risk Score: ${score}/100`));
  }
}

function printIssue(issue, index) {
  const sev    = severityColor(issue.severity);
  const border = issue.severity === "CRITICAL" ? chalk.red("│") :
                 issue.severity === "HIGH"     ? chalk.red("│") :
                 issue.severity === "MEDIUM"   ? chalk.yellow("│") : chalk.cyan("│");

  console.log();
  console.log(border + "  " + sev(`[${issue.severity}]`) + " " + chalk.white.bold(issue.type) + chalk.gray(" → ") + chalk.blueBright(issue.affected));
  console.log(border + "  " + chalk.gray(issue.description));
  console.log(border + "  " + chalk.red("⚠ Real-world harm: ") + chalk.white(issue.real_world_harm));
}

// ─── PROMPT USER ──────────────────────────────────────────────────────────────
async function promptUser(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise(resolve => rl.question(question, ans => { rl.close(); resolve(ans.trim()); }));
}

// ─── CALL OLLAMA ──────────────────────────────────────────────────────────────
async function analyze(policyText) {
  const controller = new AbortController();
  const timeout    = setTimeout(() => controller.abort(), 120000);

  try {
    const res = await fetch(OLLAMA_URL, {
      method:  "POST",
      signal:  controller.signal,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model:    MODEL,
        stream:   false,
        messages: [
          { role: "system", content: SYSTEM_PROMPT },
          { role: "user",   content: `Analyze this RBAC policy. Return ONLY the JSON object:\n\n${policyText}` },
        ],
      }),
    });

    clearTimeout(timeout);

    if (!res.ok) {
      const txt = await res.text();
      throw new Error(`Ollama HTTP ${res.status}: ${txt.slice(0, 200)}`);
    }

    const data  = await res.json();
    const raw   = data.message?.content || "";

const match = raw.match(/\{[\s\S]*\}/);
if (!match) throw new Error("LLaMA returned no valid JSON. Try a larger model.");

let jsonStr = match[0];

// Fix 1: remove backtick template literals
jsonStr = jsonStr.replace(/:\s*`([^`]*)`/g, (_, inner) => {
  const escaped = inner
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\n/g, "\\n")
    .replace(/\r/g, "\\r")
    .replace(/\t/g, "\\t");
  return `: "${escaped}"`;
});

// Fix 2: remove trailing commas
jsonStr = jsonStr.replace(/,\s*([}\]])/g, "$1");

// Fix 3: fix raw newlines/tabs inside JSON string values
jsonStr = jsonStr.replace(/"((?:[^"\\]|\\.)*)"/gs, (match) => {
  return match
    .replace(/\n/g, "\\n")
    .replace(/\r/g, "\\r")
    .replace(/\t/g, "\\t");
});

// Fix 4: last resort — if it still fails, strip all control characters and retry
try {
  return JSON.parse(jsonStr);
} catch (e) {
  const cleaned = jsonStr.replace(/[\x00-\x1F\x7F]/g, (char) => {
    if (char === "\n") return "\\n";
    if (char === "\r") return "\\r";
    if (char === "\t") return "\\t";
    return "";
  });
  return JSON.parse(cleaned);
}


  } catch (e) {
    clearTimeout(timeout);
    if (e.name === "AbortError") {
      throw new Error("Request timed out after 2 minutes. Try a smaller model.");
    }
    if (e.message.includes("ECONNREFUSED") || e.message.includes("fetch failed")) {
      throw new Error(
        "Cannot connect to Ollama.\n\n" +
        "  Start it with:  OLLAMA_ORIGINS=* ollama serve\n\n" +
        "  (Mac/Linux) or:\n" +
        "  $env:OLLAMA_ORIGINS='*'; ollama serve   (PowerShell)\n"
      );
    }
    throw e;
  }
}

// ─── SAVE FIXED POLICY ────────────────────────────────────────────────────────
async function saveFixed(fixedPolicy) {
  const outPath = path.resolve("policy_fixed.rbac");
  fs.writeFileSync(outPath, fixedPolicy, "utf8");
  console.log(chalk.green(`\n  ✓ Fixed policy saved to: `) + chalk.white(outPath));
}

// ─── MAIN ─────────────────────────────────────────────────────────────────────
async function main() {
  console.clear();
  console.log(divider("═"));
  console.log(chalk.bold.cyan("  RBAC POLICY ANALYZER  ") + chalk.gray(`— model: ${MODEL}`));
  console.log(chalk.gray("  Local AI via Ollama · No API key required"));
  console.log(divider("═"));

  // ── Choose input ──
  console.log();
  console.log(chalk.white("  Choose policy source:"));
  console.log(chalk.gray("  [1] Basic sample   (5 roles, 2 users)"));
  console.log(chalk.gray("  [2] Enterprise sample (12 roles, 8 users)"));
  console.log(chalk.gray("  [3] Load from file  (provide path)"));
  console.log(chalk.gray("  [4] Paste policy    (type/paste, then enter END on a new line)"));
  console.log();

  const choice = await promptUser(chalk.cyan("  → "));

  let policyText = "";

  if (choice === "1") {
    policyText = SMALL_POLICY;
    console.log(chalk.gray("\n  Using basic sample policy."));
  } else if (choice === "2") {
    policyText = LARGE_POLICY;
    console.log(chalk.gray("\n  Using enterprise sample policy."));
  } else if (choice === "3") {
    const filePath = await promptUser(chalk.cyan("\n  File path: "));
    if (!fs.existsSync(filePath)) {
      console.log(chalk.red(`\n  ✕ File not found: ${filePath}`));
      process.exit(1);
    }
    policyText = fs.readFileSync(filePath, "utf8");
    console.log(chalk.gray(`\n  Loaded: ${filePath}`));
  } else if (choice === "4") {
    console.log(chalk.gray("\n  Paste your policy below. Type END on a new line when done:\n"));
    const lines = [];
    const rl    = readline.createInterface({ input: process.stdin });
    for await (const line of rl) {
      if (line.trim() === "END") { rl.close(); break; }
      lines.push(line);
    }
    policyText = lines.join("\n");
  } else {
    console.log(chalk.red("\n  Invalid choice. Exiting."));
    process.exit(1);
  }

  // ── Analyze ──
  console.log();
  console.log(divider());
  process.stdout.write(chalk.cyan("  ⠋ LLaMA is auditing your policy..."));

  const spinner = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"];
  let si = 0;
  const spin = setInterval(() => {
    process.stdout.write(`\r${chalk.cyan(`  ${spinner[si++ % spinner.length]} LLaMA is auditing your policy...`)}`);
  }, 80);

  let result;
  try {
    result = await analyze(policyText);
  } catch (e) {
    clearInterval(spin);
    process.stdout.write("\r");
    console.log(chalk.red("\n  ✕ ANALYSIS ERROR\n"));
    console.log(chalk.red("  " + e.message.split("\n").join("\n  ")));
    process.exit(1);
  }

  clearInterval(spin);
  process.stdout.write("\r" + " ".repeat(50) + "\r");

  // ── Print verdict ──
  console.log();
  console.log(divider("═"));
  verdictDisplay(result.verdict, result.risk_score);
  console.log(divider("═"));

  // ── Compliance flags ──
  if (result.compliance_flags?.length > 0) {
    console.log();
    console.log(chalk.bold("  COMPLIANCE FLAGS:"));
    result.compliance_flags.forEach(f => console.log(chalk.red(`    ⚑ ${f}`)));
  }

  // ── Issues ──
  console.log();
  if (!result.issues || result.issues.length === 0) {
    console.log(chalk.green("  ✓ No violations detected. Policy is clean."));
  } else {
    console.log(chalk.bold(`  ISSUES FOUND: ${result.issues.length}`));
    console.log(divider());
    result.issues.forEach((issue, i) => printIssue(issue, i));
  }

  // ── Fix summary ──
  console.log();
  console.log(divider());
  console.log(chalk.bold("  WHAT WAS FIXED:"));
  console.log(chalk.gray("  " + result.fix_summary));

  // ── Fixed policy ──
  if (result.fixed_policy && result.issues?.length > 0) {
    console.log();
    console.log(divider());
    console.log(chalk.bold("  CORRECTED POLICY:"));
    console.log();
    result.fixed_policy.split("\n").forEach(line => {
      console.log(chalk.gray("    ") + chalk.white(line));
    });

    // ── Offer to save ──
    console.log();
    const save = await promptUser(chalk.cyan("  Save fixed policy to policy_fixed.rbac? (y/n): "));
    if (save.toLowerCase() === "y") {
      await saveFixed(result.fixed_policy);
    }
  }

  console.log();
  console.log(divider("═"));
  console.log(chalk.gray("  Done. Run again to analyze another policy."));
  console.log(divider("═"));
  console.log();
}

main();
